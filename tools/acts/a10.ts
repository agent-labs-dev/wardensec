import { SIGNING_ACTIONS } from "../../src/setup/step-actions.js";
import { EDGE_STACK } from "./defaulted.js";
import { type ActSpec, MINUTE } from "./spec.js";

export const A10 = {
  id: "A10",
  title: "The console endpoint",
  kind: "stack",
  purpose:
    "The load balancer, the certificate, Cognito with the sign-in account, the web firewall and the signer: one public surface with your findings behind it.",
  stack: EDGE_STACK,
  actions: SIGNING_ACTIONS,
  needs: ["A01", "A02", "A09"],
  because: [
    "this step submits a template URL in your release bucket, and until the release is published there is no object there for AWS to read",
    "its InstallId is read from wardensec-base, which A02 creates and draws the install's one id into, so until A02 has run nothing can say which id the stack carries",
    "the console endpoint stack gives the delegation ten minutes to answer and an early launch costs a full delete-and-relaunch, so it waits for the records to be live",
  ],
  // A11's chart reads the console's host names and target group from this stack's ValuesForRender.
  optional: false,
  verifiedBy: "R1",
  typicalMs: 20 * MINUTE,
} satisfies ActSpec;
