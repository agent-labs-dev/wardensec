import { DEPLOY_ROLE_RENDERED, HUB_DEFAULTED } from "./defaulted.js";
import { HUB_FIXED, HUB_MODEL_PARAMS, HUB_PARAMETERS } from "./hub.js";
import { type ActSpec, MINUTE } from "./spec.js";

export const A06: ActSpec = {
  id: "A06",
  title: "The hub",
  kind: "stack",
  purpose:
    "The state bucket, the keys, the ledger, the ledger bucket and its ledger writer, the people key, the setup code's commitment, the network bindings, the scanner's read-only role under its boundary, the alarms and the pager. The biggest step in the install and the one that carries the choices that cannot be undone.",
  stack: {
    nameKey: "hub",
    template: "hub",
    region: "session",
    parameters: HUB_PARAMETERS,
    fixed: HUB_FIXED,
    rendered: {
      ...HUB_MODEL_PARAMS,
      ...DEPLOY_ROLE_RENDERED,
      AdministratorChecksSecurityGroupId:
        "The install service reads the administrator’s checks security group from the installation service’s stack outputs.",
    },
    defaulted: HUB_DEFAULTED,
  },
  cardNotes: [
    "In a shared VPC this step uses the existing endpoint policies, private DNS and S3 routes. The dedicated network uses its own endpoints and keeps its Resolver query logs for one day.",
  ],
  actions: [
    ["iam", "ListRoles"],
    ["iam", "ListUsers"],
    ["cloudtrail", "DescribeTrails"],
    ["ec2", "DescribeRegions"],
    ["s3", "PutObject"],
  ],
  needs: ["A01", "A02", "A05"],
  because: [
    "this step submits a template URL in your release bucket, and until the release is published there is no object there for AWS to read",
    "its InstallId is read from wardensec-base, which A02 creates and draws the install's one id into, so until A02 has run nothing can say which id the stack carries; the same stack makes the roles the hub names",
    "the hub's OidcProviderArn is read back with iam:GetOpenIDConnectProvider and its Pod Identity associations hand credentials to pods through the agent, and the cluster step is what registers the one and installs the other",
  ],
  optional: false,
  // R5 reads the endpoint path this stack uses.
  verifiedBy: "R5",
  typicalMs: 8 * MINUTE,
};
