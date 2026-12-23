import type { ClusterPack } from "../stack.js";

// One EKS cluster that can take a Fargate profile. Accounts, ids and addresses are made up.
export const PACK: ClusterPack = {
  cluster: "prod",
  account: "111122223333",
  region: "eu-west-1",
  vpcId: "vpc-0123456789abcdef0",
  vpcCidr: "10.0.0.0/16",
  privateSubnets: ["subnet-0aaaaaaaaaaaaaaaa", "subnet-0bbbbbbbbbbbbbbbb"],
  fargateInRegion: true,
  oidcIssuer: "oidc.eks.eu-west-1.amazonaws.com/id/0123456789ABCDEF0123456789ABCDEF",
  podCidrs: ["10.0.0.0/17"],
  nodeCidrs: ["10.0.128.0/18"],
  apiAddresses: ["10.0.130.10", "10.0.131.10"],
  endpointCidrs: ["52.94.0.0/22", "3.5.64.0/21"],
  endpointPrefixLists: ["pl-6da54004"],
  executorRepositoryArn: "arn:aws:ecr:eu-west-1:111122223333:repository/wardensec/executor",
  foothold: {
    n: 7,
    source: "arn:aws:iam::111122223333:role/shop-web-irsa",
    managedPolicyArns: ["arn:aws:iam::111122223333:policy/shop-web"],
    inline: [],
  },
};
