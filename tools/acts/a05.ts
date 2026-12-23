import { LANE_FOOTPRINT_BUDGETS } from "../../src/install/footprint-size.js";
import node from "../../src/model/embedded-node.json" with { type: "json" };
import { type ActSpec, MINUTE } from "./spec.js";

// WHY THIS IS AN ACT AND NOT A HAND-OFF, and why it sits here.
export const A05: ActSpec = {
  id: "A05",
  title: "Cluster readiness",
  kind: "stack",
  purpose:
    "Registers the cluster's IAM OIDC provider, installs the Pod Identity agent and creates the dedicated node group in private subnets read from your route tables before you approve. It refuses a control plane EKS no longer serves and a managed CNI that does not enforce NetworkPolicy before anything is built, and names what fixes each.",
  stack: {
    nameKey: "cluster",
    template: "cluster",
    region: "session",
    parameters: [
      { name: "InstallId", from: "installId" },
      { name: "ClusterName", from: "cluster" },
      { name: "NodeGroupName", from: "nodeGroupName" },
      // Read before the card is rendered, so the operator sees the subnet, its zone, its route table and its NAT before
      // they approve.
      { name: "NodeSubnetIds", from: "clusterPrivateSubnetIds" },
      { name: "ExistingPodIdentityAddon", from: "clusterPodIdentityAddon" },
      { name: "ExistingOidcProviderArn", from: "clusterExistingOidcProviderArn" },
      // What the removed cluster check read and returned, now read by setup (and derived by the gate) directly.
      { name: "OidcIssuerHost", from: "clusterOidcIssuerHost" },
      { name: "ClusterSecurityGroupId", from: "clusterSecurityGroupId" },
      // Read back from this stack: Defend's access entry exists only with
      // DefendEnabled=yes and the verifier group A17 read from the Defend stack.
      { name: "DefendEnabled", from: "clusterDefendEnabled" },
      { name: "VerifierSecurityGroupId", from: "clusterVerifierSecurityGroupId" },
      // The base's node role (A02 writes a borrowed one from the nodeRoleArn answer); empty creates wardensec-node.
      { name: "NodeRoleArn", from: "baseNodeRoleArn" },
    ],
    // The node group's shape.
    rendered: {
      AdministratorNodeSecurityGroupId:
        "The install service reads the administrator’s node security group from the installation service’s stack outputs.",
    },
    defaulted: {
      FootprintSize: `Default standard, two console and two egress replicas behind disruption budgets and a ${LANE_FOOTPRINT_BUDGETS.standard.memoryMib} MiB event lane rated up to ${LANE_FOOTPRINT_BUDGETS.standard.ratedEventsPerSec} events/s. Small (${LANE_FOOTPRINT_BUDGETS.small.memoryMib} MiB event lane, up to ${LANE_FOOTPRINT_BUDGETS.small.ratedEventsPerSec} events/s) is an approver's choice, signed with install.params from Install › Parameters after the first signature, which the install service then keeps on every plan of this stack; this step never makes it.`,
      AmiType:
        "Default BOTTLEROCKET_x86_64, because this repository's own workflow publishes linux/amd64 images only. An arm64 AMI is a choice that has to be made together with an arm64 image and a t4g instance type, so it is not one a step makes on its own: --parameter AmiType=... with --parameter InstanceTypes=... .",
      CapacityType: "Default ON_DEMAND. A spot interruption can delay the scanner’s next run.",
      InstanceTypes: `Default ${node.instanceType} for peak workloads and dedicated console pod interfaces. EKS replaces a node group to change its type, AMI or capacity type, and a group with a fixed name cannot be replaced, so a re-run keeps the three the stack holds, and one that would change any of them is refused before planning: re-state the live value, or name a new group with the nodeGroupName answer.`,
      NodeCount:
        "The default uses two dedicated nodes. With one node in one zone, console, scans and live reads can stop while it is replaced. A stack with an existing count keeps it unless the approved parameters change it.",
      VolumeGiB:
        "Default 20 GiB for the data volume. A re-run resets a larger volume back to it through the launch template, so re-state a chosen size with --parameter VolumeGiB=<10..200>.",
    },
  },
  actions: [["ec2", "GetEbsDefaultKmsKeyId"]],
  needs: ["A01", "A02"],
  because: [
    "this step submits a template URL in your release bucket, and until the release is published there is no object there for AWS to read",
    "its InstallId is read from wardensec-base, which A02 creates and draws the install's one id into, so until A02 has run nothing can say which id the stack carries",
  ],
  optional: false,
  verifiedBy: "R9",
  // The node group is about four minutes and the add-on about two.
  typicalMs: 10 * MINUTE,
};
