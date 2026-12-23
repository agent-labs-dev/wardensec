import { DEPLOY_ROLE_RENDERED, HUB_DEFAULTED } from "./defaulted.js";
import { HUB_FIXED, HUB_MODEL_PARAMS, HUB_PARAMETERS } from "./hub.js";
import { type ActSpec, MINUTE } from "./spec.js";

// A06b reissues the setup code before any genesis (flow G step 1).

export const A06b: ActSpec = {
  id: "A06b",
  title: "A new setup code",
  kind: "stack",
  purpose:
    "Replaces the setup code before anybody has founded the install, when the words were lost or seen. Only while the bootstrap window is open: once A11 closes it, a new code means warden uninstall and starting again from A02, which loses nothing before the first signature. Refused once a first signature exists.",
  stack: {
    nameKey: "hub",
    template: "hub",
    region: "session",
    parameters: HUB_PARAMETERS.map((p) =>
      p.name === "GenesisCommitment" ? { name: p.name, from: "genesisReissue" as const } : p,
    ),
    fixed: HUB_FIXED,
    rendered: {
      ...HUB_MODEL_PARAMS,
      ...DEPLOY_ROLE_RENDERED,
      AdministratorChecksSecurityGroupId:
        "The install service reads the administrator’s checks security group from the installation service’s stack outputs.",
    },
    defaulted: HUB_DEFAULTED,
  },
  actions: [
    ["cloudtrail", "DescribeTrails"],
    ["ec2", "DescribeRegions"],
  ],
  needs: ["A01", "A02", "A06"],
  because: [
    "this step submits the hub template URL in your release bucket, as A06 does",
    "its InstallId is read from wardensec-base, which A02 creates and draws the install's one id into, so until A02 has run nothing can say which id the stack carries",
    "it replaces the commitment the hub stack carries, so the hub stack has to exist",
  ],
  optional: true,
  verifiedBy: "R5",
  typicalMs: 3 * MINUTE,
};
