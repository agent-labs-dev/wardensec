// EKS checks an operator's kubectl token by calling sts:GetCallerIdentity as that operator from the cluster's NAT
// address (benign mechanic eks-auth-from-cluster-nat): a person's identity, from a machine's network.
import { ACCOUNT, IDENTITY, trailRecord } from "../estate.js";
import type { BenignGenerator } from "../play.js";

const NAT = "198.18.0.21";
const AUTHENTICATOR = "aws-iam-authenticator/0.6 (linux/amd64)";
// The pipeline's cluster step on its own apply role, not the deployer role: a deployer-role session outside
// CloudFormation is `direct`, which V-024 DEPLOY_ROLE_DIRECT_USE judges whatever its client.
const CLUSTER_APPLY = {
  type: "AssumedRole",
  principalId: "AROASELFPLAY00000003:pipeline-apply",
  arn: `arn:aws:sts::${ACCOUNT}:assumed-role/cluster-apply/pipeline-apply`,
  accountId: ACCOUNT,
  accessKeyId: "ASIASELFPLAYAPPLY001",
  sessionContext: {
    sessionIssuer: {
      type: "Role",
      principalId: "AROASELFPLAY00000003",
      arn: `arn:aws:iam::${ACCOUNT}:role/cluster-apply`,
      accountId: ACCOUNT,
      userName: "cluster-apply",
    },
    attributes: { mfaAuthenticated: "false" },
  },
};

export const generator: BenignGenerator = {
  id: "eks-token-review",
  mechanics: ["eks-auth-from-cluster-nat"],
  variants: [
    {
      id: "eks-token-review.operator-kubectl",
      what: "An operator runs kubectl for an hour; the cluster validates the token every few minutes from its NAT",
      act(e, at, rand) {
        for (let i = 0; i < 12; i++) {
          e.trail.push(
            trailRecord({
              id: rand.uuid(),
              at: at - 4 * 3600_000 + i * 5 * 60_000,
              name: "GetCallerIdentity",
              source: "sts.amazonaws.com",
              identity: IDENTITY.alice,
              ip: NAT,
              agent: AUTHENTICATOR,
              extra: { readOnly: true },
            }),
          );
        }
      },
    },
    {
      id: "eks-token-review.pipeline-kubectl",
      what: "The deploy pipeline applies manifests; the cluster validates the pipeline's token from its NAT",
      act(e, at, rand) {
        for (let i = 0; i < 3; i++) {
          e.trail.push(
            trailRecord({
              id: rand.uuid(),
              at: at - 2 * 3600_000 + i * 20_000,
              name: "GetCallerIdentity",
              source: "sts.amazonaws.com",
              identity: CLUSTER_APPLY,
              ip: NAT,
              agent: AUTHENTICATOR,
              extra: { readOnly: true },
            }),
          );
        }
      },
    },
  ],
};
