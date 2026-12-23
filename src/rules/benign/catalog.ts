// The benign-mechanics catalogue (DESIGN): every cloud mechanic that once read as a finding and is now handled in code
// — a classifier, a collector read, a rule clause — rather than by a suppression somebody has to renew.
export interface BenignMechanic {
  id: string;
  // What the cloud does that looked like a finding.
  mechanic: string;
  // How the product reads it now.
  handled: string;
  // The module that carries the handling, and the test that pins it (paths from the repository root).
  where: string;
  test: string;
  // A phrase of the pinning test's own title (`it(...)` / `describe(...)`), so the pin is a runnable test that proves
  // the mechanic and not the file it sits in.
  test_names: string;
  since: string;
}

export const BENIGN_MECHANICS: readonly BenignMechanic[] = [
  {
    id: "eks-auth-from-cluster-nat",
    mechanic:
      "EKS validates an operator's kubectl token by calling sts:GetCallerIdentity as that operator from the cluster's NAT address, so a person's identity appears from a machine's network.",
    handled:
      "The NAT gateways' and elastic addresses are the environment's own egress (org_egress) and never fire a network check.",
    where: "src/normalise/ipclass.ts",
    test: "src/normalise/ipclass.test.ts",
    test_names: "NAT/EIP inventory as org_egress",
    since: "2026-09-24",
  },
  {
    id: "instance-own-public-address",
    mechanic: "A node without a NAT calls AWS from its own auto-assigned public address, which is not an elastic IP.",
    handled:
      "The ec2 collector adds every instance's own public IPv4 and global IPv6 addresses to org_egress (private space filtered).",
    where: "src/collectors/aws/ec2.ts",
    test: "src/collectors/aws/ec2.test.ts",
    test_names: "streams one page per call",
    since: "2026-09-24",
  },
  {
    id: "own-vpc-endpoint",
    mechanic:
      "A call through a VPC endpoint arrives in CloudTrail with a private source address that could be anyone's VPC.",
    handled:
      "A vpcEndpointId that is one of the environment's own DescribeVpcEndpoints ids classifies as org_egress; a private address alone does not.",
    where: "src/normalise/ipclass.ts",
    test: "src/normalise/ipclass.test.ts",
    test_names: "own VPC endpoints",
    since: "2026-09-24",
  },
  {
    id: "own-egress-on-a-blocklist",
    mechanic:
      "A NAT gateway's address can land on a reputation list (a compromised pod behind it, an abuse report against the block); the environment's own calls would then read as from a known-bad address.",
    handled:
      "The classifier decides org_egress before it reads the threat feeds, so the environment's own egress never classifies as tor_exit or known_bad and never fires the known-bad-caller check.",
    where: "src/normalise/ipclass.ts",
    test: "src/normalise/ipclass.test.ts",
    test_names:
      "a Tor exit is tor_exit and a listed address is known_bad, before AWS's ranges; the environment's own egress first",
    since: "2026-09-25",
  },
  {
    id: "aws-published-ranges",
    mechanic:
      "Lambda functions, Fargate tasks and nodes booting from auto-assigned addresses call from AWS's own address pool, a different /24 every day.",
    handled:
      "An address inside the baked ip-ranges.json and outside the environment's egress is aws_cloud, which the new-network and off-host checks never read as a person somewhere.",
    where: "src/normalise/awsranges.ts",
    test: "src/normalise/ipclass.test.ts",
    test_names: "aws_cloud",
    since: "2026-09-24",
  },
  {
    id: "sts-get-session-token",
    mechanic: "sts:GetSessionToken is the MFA step itself: CloudTrail records it as a write with no factor on it yet.",
    handled: "V-017a counts it as neither a write nor evidence about MFA.",
    where: "src/rules/core/V-017a.ts",
    test: "src/rules/core/V-017a.test.ts",
    test_names: "MFA step",
    since: "2026-09-24",
  },
  {
    id: "enclave-host-imds",
    mechanic:
      "A Nitro Enclave parent instance keeps IMDS reachable with a hop limit above one on purpose; the enclave needs it.",
    handled:
      "V-013a grades a hop limit by what the machine is: enclave host LOW, plain instance MEDIUM, cluster node HIGH.",
    where: "src/rules/posture/V-013a.ts",
    test: "src/rules/posture/V-013a.test.ts",
    test_names: "enclave host LOW",
    since: "2026-09-17",
  },
  {
    id: "service-linked-role-creation",
    mechanic:
      "AWS creates service-linked roles on a service's first use, by a non-deployer principal, with a trust that names only the service.",
    handled: "V-003 reports a creation whose trust is services-only at INFO, on the record's own class.",
    where: "src/rules/core/V-003.ts",
    test: "src/rules/core/V-003.test.ts",
    test_names: "service-linked",
    since: "2026-09-17",
  },
  {
    id: "snapshot-block-public-access-state",
    mechanic:
      "A public snapshot share is bounded by the region's EBS block-public-access state, which is read per region and may be unobserved.",
    handled:
      "V-008 states the region's block-public-access state beside a public share once it is read, and a guard-rail finding per account otherwise.",
    where: "src/rules/core/V-008.ts",
    test: "src/rules/core/V-008.test.ts",
    test_names: "block-public-access",
    since: "2026-09-17",
  },
  {
    id: "dormant-by-design",
    mechanic: "Break-glass and bootstrap identities are idle by design; an idle-identity rule reads them as removable.",
    handled:
      "A dormant_by_design allowlist entry lowers V-041 one step with I10's facts, and any use after its review date alerts.",
    where: "src/rules/core/V-041.ts",
    test: "src/rules/core/V-041.test.ts",
    test_names: "dormant_by_design",
    since: "2026-09-18",
  },
];
