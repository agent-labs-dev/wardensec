import { FIRST_SIGNATURE_WORDS } from "../../src/authority/words/first-signature.js";
import { PAIRING_ACTIONS } from "../../src/setup/step-actions.js";
import { type ActSpec, MINUTE } from "./spec.js";

export const A13: ActSpec = {
  id: "A13",
  title: "First signature",
  kind: "handoff",
  purpose:
    "The first approver signs the first signature in a browser with one passkey, against the permanent signing hostname and never a local console. The first signature carries the parameter snapshot, any accepted gaps and the install-day choices, and it is what every later decision is checked against.",
  cardNotes: [
    `Choose “${FIRST_SIGNATURE_WORDS.action}”. Setup publishes the pairing offer and draft add-only. The receipt offers an optional spare after the first record.`,
    "The first signature may carry the install-day choices, each effective at position 0 and listed in the readback: channels, assurance rows, Defend, egress hosts, the model and one co-founder's invite; turning Defend on later takes effect at once with two approvers, or after 1 hour with one approver, with notice.",
    "The first signature needs one alarm channel and your notice address; a second alarm channel is recommended, never required.",
    "No Watchdog in this release: the first signature is signed without one, and the assurance panel shows that as posture, not a refusal.",
  ],
  who: 'the first approver, on their own device. A passkey registered against 127.0.0.1 would be bound to rpId "localhost" and every decision signed with it would be refused the moment the console moved.',
  actions: PAIRING_ACTIONS,
  needs: ["A11", "A10"],
  because: [
    "the decision ledger the passkeys sign into is written by a run, and no run has happened before the scanner is deployed",
    "the signing hostname a passkey binds to for life is created by the console endpoint",
  ],
  // Optional only because R12 settles as not_needed where the page cannot see the passkeys
  // (src/install/checks/r12-people.ts), and a required act whose row says not_needed stops the walk.
  optional: true,
  verifiedBy: "R12",
  typicalMs: 10 * MINUTE,
};
