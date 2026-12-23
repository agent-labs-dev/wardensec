import { type ActSpec, MINUTE } from "./spec.js";

// A17b, Defend's hands (builder decisions).
export const A17b: ActSpec = {
  id: "A17b",
  title: "Defend's executor",
  kind: "local",
  purpose:
    "Gives Defend the roles it steps through in this account, each step small, reversible and time-boxed, and subscribes each approver's confirmation address to the confirm topic.",
  cardNotes: [
    "Rings the install service's reconcile trigger, which deploys wardensec-member-defend with values it reads itself, after this step signs the fence-writer zip with this account's own signing profile; this machine applies nothing.",
    "Lambda requests and execution, plus log ingestion and storage, are billed by use. Paste links from AWS subscription emails into warden alerts confirm.",
  ],
  needs: ["A17"],
  because: ["the member stack reads the isolated network's address and STS endpoint from the Defend stack"],
  optional: true,
  verifiedBy: "R3",
  performs: {
    stacks: [
      {
        stack: "wardensec-member-defend",
        as: "the install service applies it",
        quote: {
          MemberExecutionRoleName: "Wardensec-MemberExec",
          FencePolicyArn: "arn:aws:iam::111111111111:policy/wardensec/Wardensec-Defend-Fence-abcdefgh",
          DefendEnabled: "yes",
          GlobalRegion: "us-east-1",
          HubRegion: "us-east-1",
        },
      },
    ],
    irreversible: [],
    onFailure: ["The terminal checks whether AWS finished deploying the stack."],
    willNot: ["Take a response action without a signed plan or standing order."],
    actions: [["Deploy", "The install service creates or updates the executor stack."]],
  },
  typicalMs: 5 * MINUTE,
};
