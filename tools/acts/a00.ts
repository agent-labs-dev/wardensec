import { type ActSpec, MINUTE } from "./spec.js";

export const A00: ActSpec = {
  id: "A00",
  title: "Preflight",
  kind: "local",
  purpose:
    "Read, and change nothing: who you are and whether the session proves MFA, the region, the organization and its delegated administrators, the Lambda concurrency quota, the cluster and its access mode, endpoint and audit logging, the parent zone, an existing install, and this workstation's clock.",
  cardNotes: [
    "A00 refuses only what no later step could work around: a partition other than aws, an install already here, a clock more than five minutes out, or no cluster this release can run on.",
    "Assurance is offered and never required: the management account, an unproven MFA, audit logging off, private endpoint access off and no Watchdog each print as posture with what turning it on costs.",
    "Each prerequisite that is a change to your cluster says so, with its one command: turning on access entries cannot be undone, while network policy enforcement and the Pod Identity agent can be.",
    "With no organization no service control policy can guard Warden, so A00 names the session cutoffs that stand instead: a permissions boundary on its installer and deploy roles, termination protection on its stacks, and policies only Wardensec-Deploy may change. It also names the one sign-in only you can close: whoever may operate a wardensec- stack steps as Wardensec-Deploy.",
  ],
  needs: [],
  because: [],
  optional: false,
  // P0: setup's own verifier, the preflight's reads run again on every walk (src/setup/preflight.ts).
  verifiedBy: "P0",
  typicalMs: 1 * MINUTE,
};
