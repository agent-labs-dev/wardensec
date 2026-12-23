import { releaseCommand } from "../../src/release/command.js";
import { STACKSET_RCP_SCOPE } from "../../src/setup/org/door.js";
import { type ActSpec, MINUTE } from "./spec.js";

export const A15: ActSpec = {
  id: "A15",
  title: "Organization",
  kind: "handoff",
  purpose:
    "The service control policy and the resource control policy that pin what Warden may ever become, attached to the hub account and named OUs as applicable. Offered only when this account is in an organization; a single account is a complete install without it.",
  cardNotes: [
    STACKSET_RCP_SCOPE,
    "The hub operator runs `warden handoff org` in the hub account and gives the bundle to the management account administrator.",
    "The organization admin types this hub's account id themselves: the typed id is their consent to which hub the guards protect, never a value Warden fills in.",
    `Before applying wardensec-org, the admin runs \`${releaseCommand("org", undefined, ["<hub-account-id>", "<ou-id>"], "<release>")}\` (one OU id or more) in the management account: read only, it checks the typed hub and counts each target's directly attached policies against the limit of five per type. Applying the stack stays their own step.`,
  ],
  who: "an organization admin, in the management account. The hub account structurally does not have this authority and must never be given it.",
  needs: ["A07"],
  because: ["the guards name the hub's roles and endpoints, so they are written after the hub exists"],
  optional: true,
  verifiedBy: "R8",
  typicalMs: 10 * MINUTE,
};
