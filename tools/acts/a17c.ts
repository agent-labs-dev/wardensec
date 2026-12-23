import { type ActSpec, MINUTE } from "./spec.js";

// A17c, Defend in each cluster (builder decisions).
export const A17c: ActSpec = {
  id: "A17c",
  title: "Defend in each cluster",
  kind: "local",
  purpose:
    "Lets the verifier reach each cluster in Defend's scope: the resident cluster's own stack turns Defend's access entry on, and every other cluster of this account gets its own Defend cluster stack.",
  cardNotes: [
    "Rings the install service's reconcile trigger and reads back wardensec-cluster and each wardensec-defend-cluster stack; the cluster stack then carries DefendEnabled and the verifier's security group, so a later A05 keeps Defend's access entry.",
    "A cluster in another account is named and left to the organization administrator; this release deploys only the hub account's clusters.",
  ],
  actions: [["lambda", "InvokeFunction"]],
  needs: ["A17b"],
  because: ["the cluster pieces admit the verifier the Defend stack made, once its executor exist"],
  optional: true,
  verifiedBy: "R3",
  typicalMs: 5 * MINUTE,
};
