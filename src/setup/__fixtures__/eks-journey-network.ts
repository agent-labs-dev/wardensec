import { ACCOUNT, ENV, INSTALL, REGION } from "../../gate/__fixtures__/head-world.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { readPrivateApiRules } from "../eks-network-approval.js";
import {
  createAdministratorNetwork,
  readAdministratorNetwork,
  readNetworkScope,
  verifiedNetworkReceipt,
} from "../network/administrator.js";

export async function prepareNetwork(release: string, created: number) {
  const vpcId = "vpc-0123456789abcdef0";
  const apiGroup = "sg-0123456789abcdef0";
  const subnets = ["subnet-0aaaaaaaaaaaaaaa1", "subnet-0aaaaaaaaaaaaaaa2"];
  const groups = {
    NodeSecurityGroupId: "sg-00000000000000001",
    ConsoleSecurityGroupId: "sg-00000000000000002",
    HandsSecurityGroupId: "sg-00000000000000003",
    AlbSecurityGroupId: "sg-00000000000000004",
    ChecksSecurityGroupId: "sg-00000000000000005",
  };
  let stack: { name: string; id: string; template: string; token: string } | undefined;
  const admin: AwsCaller = {
    call: (service, action, input, schema) => {
      switch (action) {
        case "DescribeCluster":
          return schema.parseAsync({
            cluster: {
              arn: ENV.CLUSTER_ARN,
              status: "ACTIVE",
              endpoint: `https://api.${REGION}.eks.amazonaws.com`,
              resourcesVpcConfig: {
                endpointPrivateAccess: true,
                vpcId,
                subnetIds: subnets,
                clusterSecurityGroupId: apiGroup,
              },
            },
          });
        case "DescribeManagedPrefixLists":
          return schema.parseAsync({
            PrefixLists: [
              { PrefixListName: `com.amazonaws.${REGION}.s3`, OwnerId: "AWS", PrefixListId: "pl-6ea54007" },
            ],
          });
        case "CreateStack": {
          const name = String(input.StackName);
          stack = {
            name,
            id: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/00000000-0000-4000-8000-000000000094`,
            template: String(input.TemplateBody),
            token: String(input.ClientRequestToken),
          };
          return schema.parseAsync({ StackId: stack.id });
        }
        case "DescribeStacks":
          if (!stack) throw new AwsCallError(service, action, "ValidationError", 400, "Stack does not exist");
          return schema.parseAsync({
            Stacks: [
              {
                StackName: stack.name,
                StackId: stack.id,
                CreationTime: new Date(created),
                StackStatus: "CREATE_COMPLETE",
                Outputs: Object.entries(groups).map(([OutputKey, OutputValue]) => ({ OutputKey, OutputValue })),
              },
            ],
          });
        case "GetTemplate":
          return schema.parseAsync({ TemplateBody: stack?.template });
        case "DescribeStackEvents":
          return schema.parseAsync({
            StackEvents: [
              {
                ResourceType: "AWS::CloudFormation::Stack",
                ResourceStatus: "CREATE_IN_PROGRESS",
                PhysicalResourceId: stack?.id,
                ClientRequestToken: stack?.token,
              },
            ],
          });
        default:
          throw new Error(`Unexpected network read ${action}`);
      }
    },
  };
  const review = await readNetworkScope(admin, {
    clusterArn: ENV.CLUSTER_ARN,
    clusterName: "prod-eks",
    installId: INSTALL,
    release,
    region: REGION,
  });
  if ((await readAdministratorNetwork(admin, review, null)).state !== "absent")
    throw new Error("Network estate is occupied");
  await createAdministratorNetwork(admin, review);
  const network = await readAdministratorNetwork(admin, review, null);
  if (network.state !== "created") throw new Error("Network did not verify");
  const paths = (["hands", "node"] as const).map((caller) => ({
    caller,
    source: caller === "hands" ? network.groups.HandsSecurityGroupId : network.groups.NodeSecurityGroupId,
    destination: apiGroup,
    owner: ACCOUNT,
  }));
  const actual = await readPrivateApiRules(
    {
      describeSecurityGroupRules: async () => ({
        next: null,
        items: paths.map((path, i) => ({
          ruleId: `sgr-${String(i + 1).padStart(17, "0")}`,
          groupId: apiGroup,
          isEgress: false,
          ipProtocol: "tcp",
          fromPort: 443,
          toPort: 443,
          cidrIpv4: null,
          cidrIpv6: null,
          prefixListId: null,
          referencedGroupId: path.source,
        })),
      }),
    },
    paths,
  );
  const receipt = verifiedNetworkReceipt(
    JSON.stringify({
      ...review.scope,
      network_sha256: review.sha256,
      rules_verified_at: new Date(created).toISOString(),
      stack: network.id,
      groups: network.groups,
      rules: actual.rules,
      subnets,
      endpoints: subnets.map((subnet, i) => ({
        interface: `eni-${String(i + 1).padStart(17, "0")}`,
        address: `10.0.${i + 1}.10`,
        subnet,
      })),
    }),
    ENV.CLUSTER_ARN,
    INSTALL,
    release,
  );
  if (!receipt) throw new Error("Invalid embedded network receipt");
  return receipt;
}
