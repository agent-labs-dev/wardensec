import { ALL_KEEPER_KEYS_LOST } from "../../src/authority/genesis-words.js";
import { DEPLOY_ROLE_RENDERED, HUB_DEFAULTED } from "./defaulted.js";
import { HUB_FIXED, HUB_MODEL_PARAMS, HUB_PARAMETERS } from "./hub.js";
import { type ActSpec, MINUTE } from "./spec.js";

// The historic A18 shape is retained for reading previously approved plans.
const FROM_NEW: Readonly<Record<string, "authorityGenerationNext" | "genesisNewGeneration">> = {
  AuthorityGeneration: "authorityGenerationNext",
  GenesisCommitment: "genesisNewGeneration",
};

export const A18: ActSpec = {
  id: "A18",
  title: "A new approver set",
  kind: "stack",
  purpose: ALL_KEEPER_KEYS_LOST,
  stack: {
    nameKey: "hub",
    template: "hub",
    region: "session",
    parameters: HUB_PARAMETERS.map((p) => {
      const from = FROM_NEW[p.name];
      return from === undefined ? p : { name: p.name, from };
    }),
    fixed: HUB_FIXED,
    rendered: {
      ...HUB_MODEL_PARAMS,
      ...DEPLOY_ROLE_RENDERED,
      AdministratorChecksSecurityGroupId:
        "The install service reads the administrator’s checks security group from the installation service’s stack outputs.",
    },
    defaulted: HUB_DEFAULTED,
    replaces: {
      AuthorityBucket:
        "The ledger bucket moves to a new approver set: a new bucket is made, and the old one is kept with every record in it, locked for its full retention and still readable. Its approvers stop counting here",
      AuthorityBucketPolicy:
        "The ledger bucket's guard policy is made again for the new bucket; the old bucket keeps its own",
    },
  },
  actions: [
    ["cloudtrail", "DescribeTrails"],
    ["ec2", "DescribeRegions"],
  ],
  needs: ["A01", "A02", "A06"],
  because: [
    "this step submits the hub template URL in your release bucket, as A06 does",
    "its InstallId is read from wardensec-base, which A02 creates and draws the install's one id into, so until A02 has run nothing can say which id the stack carries",
    "it moves the generation of the hub stack A06 built",
  ],
  optional: true,
  verifiedBy: "R5",
  typicalMs: 5 * MINUTE,
};
