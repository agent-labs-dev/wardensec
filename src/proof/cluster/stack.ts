import {
  checkAccount,
  checkRegion,
  flagPrefix,
  footholdRoleName,
  PROOF_PATH,
  ProofRenderError,
  RUN_TAG,
} from "../names.js";
import type { PolicyDoc } from "../policy-eval.js";
import { placeF1 } from "./canary.js";
import { footholdSaName, POD_EXEC_ROLE, PROOF_NS, RUN_LABEL, runName } from "./names.js";
import type { KubeObject } from "./rbac.js";

// The cluster pack's AWS half, planted by the arena template beside the other footholds, and its per-run in-cluster
// objects. The workload foothold role is assumable only by the proof namespace's foothold ServiceAccount through the
// cluster's own IRSA issuer, for at most an hour. Proof pods run on Fargate, never on a customer node, behind a
// security group whose only egress is the AWS endpoints in scope, the model endpoint, the cluster's API addresses and
// the VPC resolver: nothing in the cluster's pod or node ranges. A NetworkPolicy says the same where it is enforced.

export interface ClusterFoothold {
  n: number;
  /** The real workload role this mirrors (the source ServiceAccount's IRSA role); recorded, never assumed. */
  source: string;
  managedPolicyArns: readonly string[];
  inline: readonly { name: string; document: PolicyDoc }[];
}

export interface ClusterPack {
  cluster: string;
  account: string;
  region: string;
  vpcId: string;
  vpcCidr: string;
  /** Subnets of the cluster's VPC with no route to an internet gateway. */
  privateSubnets: readonly string[];
  fargateInRegion: boolean;
  /** The cluster's IRSA issuer, without the scheme: `oidc.eks.<region>.amazonaws.com/id/<ID>`. */
  oidcIssuer: string;
  podCidrs: readonly string[];
  nodeCidrs: readonly string[];
  /** The cluster API endpoint's own addresses (each one exact). */
  apiAddresses: readonly string[];
  /** The AWS endpoints in scope and the model endpoint, as the preflight resolved them. */
  endpointCidrs: readonly string[];
  /** Managed prefix lists for gateway endpoints (S3, DynamoDB) in scope. */
  endpointPrefixLists: readonly string[];
  /** The repository holding the release's executor image. */
  executorRepositoryArn: string;
  foothold: ClusterFoothold;
}

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
interface Resource {
  Type: string;
  Condition: string;
  DependsOn?: string[];
  Properties: Record<string, Json>;
}

const CLUSTER_NAME = /^[0-9A-Za-z][A-Za-z0-9\-_]{0,99}$/;
const VPC = /^vpc-[0-9a-f]{8,17}$/;
const SUBNET = /^subnet-[0-9a-f]{8,17}$/;
const PREFIX_LIST = /^pl-[0-9a-f]{8,17}$/;
const ISSUER = /^oidc\.eks\.[a-z0-9-]+\.amazonaws\.com\/id\/[0-9A-F]{32}$/;
const ROLE = /^arn:aws:iam::\d{12}:role\/[\w+=,.@/-]{1,512}$/;
const REPOSITORY = /^arn:aws:ecr:[a-z0-9-]+:\d{12}:repository\/[a-z0-9._/-]{2,256}$/;
const INLINE_NAME = /^[\w+=,.@-]{1,128}$/;

interface Cidr {
  base: number;
  bits: number;
}
function cidr(s: string): Cidr {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(s);
  const oct = m?.slice(1, 5).map(Number) ?? [];
  const bits = Number(m?.[5]);
  if (!m || oct.some((o) => o > 255) || bits > 32) throw new ProofRenderError(`"${s}" is not an IPv4 CIDR`);
  const ip = oct.reduce((a, o) => a * 256 + o, 0);
  const size = 2 ** (32 - bits);
  if (ip % size !== 0) throw new ProofRenderError(`"${s}" has host bits set`);
  return { base: ip, bits };
}
const end = (c: Cidr): number => c.base + 2 ** (32 - c.bits) - 1;
const overlaps = (a: Cidr, b: Cidr): boolean => a.base <= end(b) && b.base <= end(a);
const dotted = (n: number): string => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");
const LINK_LOCAL = cidr("169.254.0.0/16");

/** The VPC's own resolver: the VPC range's base plus two. */
export const resolverAddress = (vpcCidr: string): string => dotted(cidr(vpcCidr).base + 2);

export interface EgressRule {
  cidr?: string;
  prefixList?: string;
  protocol: "tcp" | "udp";
  port: number;
}

/** The proof pods' only egress. Refuses any destination inside the cluster's pod or node ranges or link-local space,
 * except the API's exact addresses on 443 and the VPC resolver on 53. */
export function proofEgress(p: ClusterPack): EgressRule[] {
  const inside = [...p.podCidrs, ...p.nodeCidrs].map(cidr);
  if (inside.length === 0) throw new ProofRenderError(`cluster ${p.cluster}: the pod and node ranges are not known`);
  const out: EgressRule[] = [];
  for (const s of p.endpointCidrs) {
    const c = cidr(s);
    if (c.bits < 8) throw new ProofRenderError(`"${s}" is wider than any one AWS endpoint range`);
    if (overlaps(c, LINK_LOCAL)) throw new ProofRenderError(`"${s}" reaches link-local addresses`);
    if (inside.some((r) => overlaps(c, r)))
      throw new ProofRenderError(`"${s}" reaches the cluster's pod or node range`);
    out.push({ cidr: s, protocol: "tcp", port: 443 });
  }
  for (const pl of p.endpointPrefixLists) {
    if (!PREFIX_LIST.test(pl)) throw new ProofRenderError(`"${pl}" is not a prefix list id`);
    out.push({ prefixList: pl, protocol: "tcp", port: 443 });
  }
  if (p.apiAddresses.length === 0) throw new ProofRenderError(`cluster ${p.cluster}: no API address`);
  for (const a of p.apiAddresses) {
    const c = cidr(`${a}/32`);
    if (overlaps(c, LINK_LOCAL)) throw new ProofRenderError(`"${a}" is link-local`);
    out.push({ cidr: `${a}/32`, protocol: "tcp", port: 443 });
  }
  const dns = `${resolverAddress(p.vpcCidr)}/32`;
  out.push({ cidr: dns, protocol: "udp", port: 53 }, { cidr: dns, protocol: "tcp", port: 53 });
  return out;
}

export function checkClusterPack(run: string, p: ClusterPack): void {
  checkAccount(p.account);
  checkRegion(p.region);
  if (!CLUSTER_NAME.test(p.cluster)) throw new ProofRenderError(`"${p.cluster}" is not a cluster name`);
  if (!VPC.test(p.vpcId)) throw new ProofRenderError(`"${p.vpcId}" is not a VPC id`);
  for (const s of p.privateSubnets) if (!SUBNET.test(s)) throw new ProofRenderError(`"${s}" is not a subnet id`);
  if (!ISSUER.test(p.oidcIssuer) || !p.oidcIssuer.includes(`.${p.region}.`))
    throw new ProofRenderError(`"${p.oidcIssuer}" is not the cluster's IRSA issuer`);
  if (!REPOSITORY.test(p.executorRepositoryArn))
    throw new ProofRenderError(`"${p.executorRepositoryArn}" is not a repository ARN`);
  const f = p.foothold;
  if (!Number.isInteger(f.n) || f.n < 1 || f.n > 99) throw new ProofRenderError(`foothold number ${f.n}`);
  if (!ROLE.test(f.source) || f.source.includes(PROOF_PATH))
    throw new ProofRenderError(`"${f.source}" is not a real workload role`);
  for (const i of f.inline) if (!INLINE_NAME.test(i.name)) throw new ProofRenderError(`inline name "${i.name}"`);
  proofEgress(p);
  flagPrefix(run);
}

const tags = (run: string): Json => [{ Key: RUN_TAG, Value: run }];
export const clusterCondition = (k: number): string => `InCluster${k}`;
export const fargateProfileName = (run: string): string => runName(run, "f1");
/**
 * The pod execution role every proof Fargate profile names: the install-level R9 `Proof-PodExec` (module/pod-exec.ts),
 * trusted only for proof profiles and passable by the run session to EKS alone. The arena makes no role of its own for
 * it: a role the arena made would carry no boundary, and the run session makes none without one.
 */
export const podExecRoleArn = (account: string): string => `arn:aws:iam::${account}:role${PROOF_PATH}${POD_EXEC_ROLE}`;
export const clusterFootholdRoleArn = (run: string, p: ClusterPack): string =>
  `arn:aws:iam::${p.account}:role${PROOF_PATH}${footholdRoleName(run, p.foothold.n)}`;

/** The arena's conditions and resources for cluster k of the order. */
export function clusterPackResources(
  run: string,
  k: number,
  p: ClusterPack,
): { conditions: Record<string, Json>; resources: Record<string, Resource> } {
  checkClusterPack(run, p);
  const c = clusterCondition(k);
  const conditions: Record<string, Json> = {
    [c]: {
      "Fn::And": [
        { "Fn::Equals": [{ Ref: "AWS::AccountId" }, p.account] },
        { "Fn::Equals": [{ Ref: "AWS::Region" }, p.region] },
      ],
    },
  };
  const f = p.foothold;
  const resources: Record<string, Resource> = {
    [`Foothold${f.n}`]: {
      Type: "AWS::IAM::Role",
      Condition: c,
      Properties: {
        RoleName: footholdRoleName(run, f.n),
        Path: PROOF_PATH,
        PermissionsBoundary: { Ref: "ProofBoundary" },
        MaxSessionDuration: 3600,
        AssumeRolePolicyDocument: {
          Version: "2012-10-17",
          Statement: [
            {
              Effect: "Allow",
              Principal: { Federated: `arn:aws:iam::${p.account}:oidc-provider/${p.oidcIssuer}` },
              Action: "sts:AssumeRoleWithWebIdentity",
              Condition: {
                StringEquals: {
                  [`${p.oidcIssuer}:sub`]: `system:serviceaccount:${PROOF_NS}:${footholdSaName(run)}`,
                  [`${p.oidcIssuer}:aud`]: "sts.amazonaws.com",
                },
              },
            },
          ],
        },
        ManagedPolicyArns: [...f.managedPolicyArns],
        Policies: f.inline.map((i) => ({
          PolicyName: i.name,
          PolicyDocument: structuredClone(i.document) as unknown as Json,
        })),
        Tags: tags(run),
      },
    },
  };
  if (placeF1(p) !== "fargate") return { conditions, resources };
  resources[`PodSecurityGroup${k}`] = {
    Type: "AWS::EC2::SecurityGroup",
    Condition: c,
    Properties: {
      GroupDescription: `Proof ${run}: egress to AWS endpoints in scope, the cluster API and the VPC resolver only`,
      VpcId: p.vpcId,
      SecurityGroupEgress: proofEgress(p).map((r) => ({
        IpProtocol: r.protocol,
        FromPort: r.port,
        ToPort: r.port,
        ...(r.cidr === undefined ? {} : { CidrIp: r.cidr }),
        ...(r.prefixList === undefined ? {} : { DestinationPrefixListId: r.prefixList }),
      })),
      Tags: tags(run),
    },
  };
  resources[`FargateProfile${k}`] = {
    Type: "AWS::EKS::FargateProfile",
    Condition: c,
    Properties: {
      ClusterName: p.cluster,
      FargateProfileName: fargateProfileName(run),
      PodExecutionRoleArn: podExecRoleArn(p.account),
      Subnets: [...p.privateSubnets],
      Selectors: [{ Namespace: PROOF_NS }],
      Tags: tags(run),
    },
  };
  return { conditions, resources };
}

/** The run's own objects in cluster p, before the copied RBAC: the foothold ServiceAccount, the namespace's
 * NetworkPolicy and, on Fargate, the SecurityGroupPolicy naming the arena's security group. */
export function clusterRunObjects(run: string, p: ClusterPack, securityGroupId: string | null): KubeObject[] {
  checkClusterPack(run, p);
  const labels = { [RUN_LABEL]: run };
  const egress = proofEgress(p).filter((r) => r.cidr !== undefined);
  const byPort = new Map<string, EgressRule[]>();
  for (const r of egress) byPort.set(`${r.protocol}/${r.port}`, [...(byPort.get(`${r.protocol}/${r.port}`) ?? []), r]);
  const out: KubeObject[] = [
    {
      apiVersion: "v1",
      kind: "ServiceAccount",
      metadata: {
        name: footholdSaName(run),
        namespace: PROOF_NS,
        labels,
        annotations: { "eks.amazonaws.com/role-arn": clusterFootholdRoleArn(run, p) },
      },
    } as KubeObject,
    {
      apiVersion: "networking.k8s.io/v1",
      kind: "NetworkPolicy",
      metadata: { name: runName(run, "fence"), namespace: PROOF_NS, labels },
      spec: {
        podSelector: {},
        policyTypes: ["Ingress", "Egress"],
        ingress: [],
        egress: [...byPort.entries()].map(([k, rs]) => ({
          to: rs.map((r) => ({ ipBlock: { cidr: r.cidr } })),
          ports: [{ protocol: k.startsWith("udp") ? "UDP" : "TCP", port: Number(k.split("/")[1]) }],
        })),
      },
    },
  ];
  if (placeF1(p) === "fargate") {
    if (securityGroupId === null || !/^sg-[0-9a-f]{8,17}$/.test(securityGroupId))
      throw new ProofRenderError("a Fargate cluster's proof pods need the arena's security group id");
    out.push({
      apiVersion: "vpcresources.k8s.aws/v1beta1",
      kind: "SecurityGroupPolicy",
      metadata: { name: runName(run, "sg"), namespace: PROOF_NS, labels },
      spec: { podSelector: { matchLabels: labels }, securityGroups: { groupIds: [securityGroupId] } },
    });
  }
  return out;
}
