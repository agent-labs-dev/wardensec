import { SIGNING_ACTIONS } from "../../src/setup/step-actions.js";
import { DEPLOY_ROLE_RENDERED } from "./defaulted.js";
import { type ActSpec, MINUTE } from "./spec.js";

// A17, Verifier and containment (3.20; with its v1_note; with).
export const A17: ActSpec = {
  id: "A17",
  title: "Verifier and containment",
  kind: "stack",
  purpose:
    "Turns Defend on: the isolated network, the verifier pinned to the adopted release and signed with this account's own code-signing profile, its confirm key and its alarms. Defend steps only on a decision your approvers signed with their passkeys, and every step is small, reversible and ends on its own.",
  cardNotes: [
    "Deploys a Defend choice the first signature carried once you answer yes to its readback here and its signed keyset is a root this launcher holds. The install service records the yes as the tag wardensec:a17-readback on Wardensec-Hub-ReadOnly, bound to this first signature, as Wardensec-Deploy, which Warden's organization policy exempts, so a member account works too.",
    "Needs no separate Watchdog and no organization: the hold mode is signed for each account, and this release offers account mode only; organization mode is refused. After the yes A17 rings the install service's reconcile trigger, which deploys the stack, and prints the deploy role and the roles that may use it for an approver to sign in Settings › Defend.",
    "A critical step asks each approver for four words mailed by the verifier, made with the confirm key only the verifier may use; A17 ends with one dry run per approver through the path the policy names, with no countdown, and off is refused while any step is in force. A choice signed later is a defend.enable: at once with two approvers, or 1 hour with one, and the install service deploys it.",
    "A containment ends when its box runs out, or now: with two approvers at once, one approver after a confirmation and 30 minutes, or at once with warden defend undo --print <act12>, which prints the undo for you to run with the deploy role. This step makes the enclave and verifier. A17b adds the roles Defend steps through, wardensec-member-defend.yaml. On EKS, A17c adds the cluster pieces.",
  ],
  stack: {
    nameKey: "defend",
    template: "defend",
    region: "session",
    parameters: [
      { name: "InstallId", from: "installId" },
      { name: "Hosting", from: "hosting" },
      // The resident cluster's VPC, which the enclave peers with.
      { name: "HubVpcId", from: "clusterVpcId" },
      // Routed to the control-plane subnets and nowhere else, read from the cluster (src/setup/resolve-defend.ts).
      { name: "ClusterSubnetCidr1", from: "controlPlaneSubnetCidr1" },
      { name: "ClusterSubnetCidr2", from: "controlPlaneSubnetCidr2" },
      { name: "ClusterSubnetCidr3", from: "controlPlaneSubnetCidr3" },
      { name: "ClusterSubnetCidr4", from: "controlPlaneSubnetCidr4" },
      { name: "ClusterRouteTable1", from: "controlPlaneRouteTable1" },
      { name: "ClusterRouteTable2", from: "controlPlaneRouteTable2" },
      { name: "ClusterRouteTable3", from: "controlPlaneRouteTable3" },
      { name: "ClusterRouteTable4", from: "controlPlaneRouteTable4" },
      { name: "ConfirmKeyArn", from: "foundationConfirmKeyArn" },
      { name: "StateBucket", from: "hubStateBucket" },
      { name: "AuthorityBucket", from: "hubAuthorityBucket" },
      { name: "Release", from: "release" },
      // the hub's code signing config and signed-code bucket, and the verifier zip as A17 signed it with this account's
      // own profile: the key the signing job wrote and that zip's digest (src/setup/code-signing.ts).
      { name: "CodeSigningConfigArn", from: "codeSigningConfigArn" },
      { name: "SignedCodeBucket", from: "signedCodeBucket" },
      { name: "VerifierSignedKey", from: "verifierSignedKey" },
      { name: "VerifierCodeSha256", from: "verifierCodeSha256" },
      // Read back on a re-run for the card; the gate reads it from its own function at plan time.
      { name: "VerifierRuntimeVersionArn", from: "verifierRuntimeVersionArn" },
      { name: "GenesisSha256", from: "genesisSha256" },
      { name: "SigningHost", from: "signingHostname" },
      // reserved only where the account allows it, read back so the Witness compares with what A17 recorded.
      { name: "ReserveConcurrency", from: "verifierReserveConcurrency" },
      // Read, never defaulted: empty in one account, the organisation's id in one.
      { name: "OrgId", from: "organizationId" },
    ],
    rendered: DEPLOY_ROLE_RENDERED,
    defaulted: {
      DeploymentStage: "The signed Defend plan selects prepare for the first approval and active for activation.",
      VerifierSignedVersion: "The activation plan pins the exact protected version of the signed verifier archive.",
      EnclaveCidr:
        "ECS uses 10.255.0.0/24 for the standalone enclave. On EKS the install service picks a /24 clear of the hub VPC routes. On either hosting it keeps an existing enclave CIDR.",
      DefendAccounts:
        "Default empty, and never typed: the accounts whose Defend writes may page are the scope approvers signed in defend.enable, and the install service fills them from its own fold each time it deploys this stack. No step knows that scope before it is signed.",
    },
  },
  actions: SIGNING_ACTIONS,
  needs: ["A01", "A02", "A06", "A10", "A13"],
  because: [
    "the install service deploys the Defend template from your release bucket",
    "its InstallId is read from wardensec-base, which A02 creates and draws the install's one id into, so until A02 has run nothing can say which id the stack carries",
    "the verifier reads and writes the state and authority buckets the hub stack made",
    "the verifier checks challenges for the signing address the console endpoint serves",
    "Defend steps only on records that fold from the first signature this step pins",
  ],
  optional: true,
  verifiedBy: "R3",
  typicalMs: 10 * MINUTE,
};
