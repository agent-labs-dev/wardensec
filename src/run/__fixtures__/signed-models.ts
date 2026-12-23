import type { HubSession } from "../../aws/identity.js";
import {
  laneEndpointPolicy,
  modelLaneBoundaryPolicy,
  modelLaneValues,
  type SignedModelRoute,
} from "../../model/scanner-route.js";
import type { HubStackFacts } from "../agents/ports.js";
import type { StepContext } from "../lifecycle.js";

export const MODEL_ACCOUNT = "123456789012";
export const MODEL_REGION = "us-east-1";
const { MODEL_ACCOUNT: account, MODEL_REGION: region } = { MODEL_ACCOUNT, MODEL_REGION };

export const signedModelEndpoint = "vpce-0a1b2c3d4e5f60718";
export const signedModelHost = `${signedModelEndpoint}-k2x9w4qe.bedrock-runtime.${region}.vpce.amazonaws.com`;
const vpc = "vpc-0123456789abcdef0";
const hubRole = `arn:aws:iam::${account}:role/Wardensec-Hub-ReadOnly`;
export const MODEL_HUB = { partition: "aws", account, role_arn: hubRole } as HubSession;
type Hosting = "eks" | "ecs";
export const MODEL_READS = [
  "endpoint",
  "role",
  "identity",
  "network",
  "boundary",
  "boundary-version",
  "session",
] as const;

export function signedModelReadback(
  route: SignedModelRoute,
  hosting: Hosting,
  now: number,
  fault?: (typeof MODEL_READS)[number],
  policyDocument?: string,
) {
  const endpointDoc = laneEndpointPolicy([route]);
  if (!endpointDoc.ok) throw new Error(endpointDoc.notRead);
  const roleTrust = {
    Version: "2012-10-17",
    Statement: [
      {
        Effect: "Allow",
        Principal: { AWS: hubRole },
        Action:
          hosting === "ecs"
            ? ["sts:AssumeRole", "sts:SetSourceIdentity"]
            : ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
        ...(hosting === "ecs"
          ? {}
          : {
              Condition: {
                StringEquals: {
                  "aws:PrincipalTag/eks-cluster-arn": `arn:aws:eks:${region}:${account}:cluster/wardensec`,
                  "aws:PrincipalTag/kubernetes-namespace": "wardensec",
                  "aws:PrincipalTag/kubernetes-service-account": "wardensec",
                },
              },
            }),
      },
    ],
  };
  const url = (doc: unknown) => encodeURIComponent(JSON.stringify(doc));
  const network = url({
    Version: "2012-10-17",
    Statement: [
      {
        Effect: "Deny",
        Action: "bedrock:InvokeModel",
        Resource: "*",
        Condition: {
          StringNotEqualsIfExists: { "aws:SourceVpce": signedModelEndpoint },
          BoolIfExists: { "aws:ViaAWSService": "false" },
        },
      },
    ],
  });
  const seen: string[] = [];
  const send = (command: {
    constructor: { name: string };
    input: { Policy?: string; RoleSessionName?: string; PolicyName?: string };
  }) => {
    let which: (typeof MODEL_READS)[number];
    let result: unknown;
    switch (command.constructor.name) {
      case "DescribeVpcEndpointsCommand":
        which = "endpoint";
        result = {
          VpcEndpoints: [
            {
              State: "Available",
              VpcEndpointId: signedModelEndpoint,
              VpcId: vpc,
              DnsEntries: [{ DnsName: signedModelHost }],
              PolicyDocument: policyDocument ?? endpointDoc.value,
            },
          ],
        };
        break;
      case "GetRoleCommand":
        which = "role";
        result = {
          Role: {
            Arn: route.roleArn,
            AssumeRolePolicyDocument: url(roleTrust),
            PermissionsBoundary: { PermissionsBoundaryArn: route.boundaryArn },
          },
        };
        break;
      case "GetRolePolicyCommand":
        which = command.input.PolicyName === "InvokeSignedModel" ? "identity" : "network";
        result = { PolicyDocument: which === "identity" ? encodeURIComponent(route.policy) : network };
        break;
      case "GetPolicyCommand":
        which = "boundary";
        result = { Policy: { DefaultVersionId: "v1" } };
        break;
      case "GetPolicyVersionCommand":
        which = "boundary-version";
        result = { PolicyVersion: { Document: encodeURIComponent(modelLaneBoundaryPolicy(route.partition)) } };
        break;
      case "AssumeRoleCommand":
        which = "session";
        if (command.input.Policy !== route.policy) throw new Error("model session policy differs");
        result = {
          AssumedRoleUser: {
            Arn: `arn:aws:sts::${account}:assumed-role/${route.roleName}/${command.input.RoleSessionName}`,
          },
          PackedPolicySize: 12,
          Credentials: {
            AccessKeyId: "test-access",
            SecretAccessKey: "test-key",
            SessionToken: "test-session",
            Expiration: new Date(now + 900_000),
          },
        };
        break;
      default:
        throw new Error(`unexpected ${command.constructor.name}`);
    }
    seen.push(which);
    return which === fault ? Promise.reject(new Error("AccessDenied")) : Promise.resolve(result);
  };
  const stack: HubStackFacts = {
    status: "UPDATE_COMPLETE",
    parameters: {
      Hosting: hosting,
      ClusterName: "wardensec",
      VpcId: vpc,
      ...modelLaneValues(route),
    },
    outputs: {
      HubRoleArn: hubRole,
      SignedModelEndpointId: signedModelEndpoint,
      SignedModelEndpointDns: signedModelHost,
    },
  };
  const ctx = {
    run: {
      config: { ...(hosting === "ecs" ? { hosting } : {}) },
      home_region: region,
      run_id: "01M1ZXFBQRDDVX0WMW5R33VVSJ",
      clock: { now: () => now },
    },
    signal: new AbortController().signal,
    clients: { client: () => ({ send }) },
  } as unknown as StepContext;
  return { ctx, stack, seen, send };
}
