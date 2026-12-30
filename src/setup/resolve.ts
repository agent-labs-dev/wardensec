import type { EnabledRegionsRead } from "./account-regions.js";
import type { ApprovedReadGuard } from "./approved-reads.js";
import { resolveWatcherZones } from "./global-watcher-zones.js";

export { type EnabledRegionsRead, enabledRegionsReader } from "./account-regions.js";

import { z } from "zod";
import { isIamEntityAbsent } from "../install/aws.js";
import { AwsCallError, type AwsCaller, callAllListed } from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { ENDPOINT_INGRESS_CIDRS } from "../install/cidr-patterns.js";
import { OPERATOR_ROLE_DEFAULTS, OPTIONAL_OPERATOR_ROLES, readExecutedStack, readStack } from "../install/context.js";
import { POD_IDENTITY_ADDON, SIGN_IN_STACK, SIGNING_HOSTNAME_CHANGE_PHRASE, STACK_NAMES } from "../install/contract.js";
import { DEPLOY_ROLE_NAME, SERIAL_DEPLOY_ROLE_NAME } from "../install/deploy-window.js";
import {
  classifyS3Endpoints,
  type EniFact,
  type GatewayFact,
  nodeTablesOf,
  planS3Path,
  proofOf,
  type S3Proof,
  type TableFact,
  wardenOnlyTables,
} from "../install/s3-path.js";
import { NO_TRAIL_GROUP, NO_TRAIL_PLAN } from "../install/trail-group.js";
import { parseValuesForRender, type ValuesForRender } from "../install/values-for-render.js";
import { vpcCidrs } from "../launch/address.js";
import {
  chooseNodeSubnet,
  enforcesNetworkPolicy,
  type NatFact,
  type NodeSubnetVerdict,
  nodeSubnetVerdict,
  type RouteTableFact,
} from "../launch/network.js";
import { consoleHostnameFor, signingHostnameFor } from "../model/hostnames.js";
import { GLOBAL_REGION } from "../model/primitives.js";
import { unavailableModelParameter } from "../model/scanner-route.js";
import { LEGACY_MODEL_PARAMETER } from "../model/scanner-words.js";
import { type AddressReader, type FactGroup, ownZoneId, readClosestPublicZoneCut } from "./address.js";
import { type Answers, alertEmailOf, consoleProviderOf, nodeGroupOf, noticeEmailOf } from "./answers.js";
import type { SetupAws } from "./aws.js";
import { ENDPOINT_ZONES, hubPrivateDnsServices } from "./cost.js";
import {
  a09bCommitment,
  a09Commitment,
  authorityBucketName,
  type CommitmentDecision,
  GENESIS_PARAMETER,
  type PositionZero,
} from "./genesis.js";
import { INSTALL_ID_HOME, readInstallId } from "./install-id.js";
import { judgeKubernetes, type ServedVersions } from "./kube-versions.js";
import { NODE_GROUP_FIXED, nodeGroupReplaced } from "./nodegroup-fixed.js";
import { readOrganizationPlacement } from "./org/org-entry.js";
import { MASKED_PARAMETER } from "./plan.js";
import { newGenerationCommitment, newGenerationDecision } from "./recover.js";
import { raiseSetupRefusal } from "./refusal.js";
import type { ReleaseCodePort } from "./release-code.js";
import { type DefendReads, isDefendSource, resolveDefendSources } from "./resolve-defend.js";
import type { GroupsRead, InstanceTagsRead } from "./s3-path.js";
import { readEndpointReach, SHARED_ENDPOINTS, sharedEndpointProof } from "./shared-endpoints.js";
import {
  ADDRESS_SOURCES,
  type KeptStack,
  keptSource,
  type NonAnswerSource,
  type ParameterSource,
  parseKeptSource,
} from "./sources.js";

// The values an act needs that nobody typed and the release does not record, read from the estate with the operator's
// own session. Resolution carries partial failure.

export interface Unread {
  source: ParameterSource;
  why: string;
  // Present when the template has a default for the left-out parameter: AWS applies it quietly, so the card says what
  // it does. Absent, AWS refuses the change set.
  defaultApplies?: string;
  // The default would be wrong for some estates, so the act waits for a typed value.
  refuseDefault?: true;
  // The act itself is refused for what was read (a genesis exists, or nothing could read whether one does).
  refuseTyped?: true;
  // The refusal's word, set only when the value was read and the act is refused for what it says.
  code?: string;
}

export interface Resolution {
  values: ReadonlyMap<ParameterSource, string>;
  provenance: ReadonlyMap<ParameterSource, string>;
  unread: readonly Unread[];
}

export interface ResolveDeps {
  // Read-only on purpose: every value here comes from a call the hosted checklist's own role is allowed to make, so the
  // door this opens is exactly as wide as the one the product already opens to verify an install.
  aws: ReadOnlyAws;
  answers: Answers;
  // Where Warden runs. Absent is eks. On ecs the network values come from the ECS stack, never from a cluster.
  hosting?: "eks" | "ecs";
  account: string;
  region: string;
  partition: string;
  // What the operator typed for this act: a typed setup-code commitment that differs is refused, not applied.
  typed?: Readonly<Record<string, string>>;
  approvedEcsZones?: readonly [string, string];
  planSharedNetwork?: true;
  setupOrganizationId?: string;
  drawn?: string;
  /** Post-approval guard over this resolution's reads; its phase names the current resolver site. */
  approvedGuard?: ApprovedReadGuard;
  // Whether the authority bucket holds position 0. Absent, every rule that needs it assumes a genesis may exist.
  positionZero?: (bucket: string) => Promise<PositionZero>;
  // The address acts' reads, through the setup door (the hosted checklist never made them). Absent, every address value
  // is unread.
  address?: AddressReader;
  // Instance tags in the node subnets, through the setup door (ec2:DescribeInstances): half of the S3 path proof. Absent
  // or refused, no table is proved and the hub creates no S3 gateway endpoint.
  instanceTags?: (ids: readonly string[]) => Promise<InstanceTagsRead>;
  // The security groups Warden's own stacks created. Absent or refused, a Lambda or endpoint interface in a node
  // subnet leaves the proof unread.
  wardenGroups?: () => Promise<GroupsRead>;
  // The account's default EBS key. The launch template asks for encrypted volumes and names no key, so a
  // customer-managed key must let the Auto Scaling service-linked role use it. Absent, the card says nothing of it.
  ebsDefaultKey?: () => Promise<EbsDefaultKeyRead>;
  // The account's enabled regions, as the gate's region rule reads them. Absent or unread, ProxiedRegions starts empty.
  enabledRegions?: () => Promise<EnabledRegionsRead>;
  globalWatcherZones?: () => Promise<string | { value: string; skipped: readonly string[] }>;
  // What EKS serves, which A05 judges the control plane by as A00 does. Absent or unread: KUBERNETES_FALLBACK.
  servedVersions?: () => Promise<ServedVersions>;
  // The release manifest and genesis record reads. Absent, the verifier digest and the genesis hash are unread.
  defend?: DefendReads;
  // Where this release's objects are: the release the launcher verified, in the bucket the base stack made. Absent or
  // unread, releaseBucket and release are unread.
  release?: { readonly bucket: string; readonly release: string } | { readonly unread: string };
  // The verified release's zip object versions. Absent, the notary's family is kept from the hub stack.
  code?: ReleaseCodePort;
}

export const EMPTY_RESOLUTION: Resolution = { values: new Map(), provenance: new Map(), unread: [] };

const VPC_ID = /^vpc-[0-9a-f]{8,17}$/;
const SG_ID = /^sg-[0-9a-f]{8,17}$/;
const IGW_ID = /^igw-[0-9a-f]{8,17}$/;
const SUBNET_ID = /^subnet-[0-9a-f]{8,17}$/;
const ROUTE_TABLE_ID = /^rtb-[0-9a-f]{8,17}$/;
const VPCE_ID = /^vpce-[0-9a-f]{8,17}$/;
const ENI_ID = /^eni-[0-9a-f]{8,17}$/;
const INSTANCE_ID = /^i-[0-9a-f]{8,17}$/;
const CIDR = /^([0-9]{1,3}\.){3}[0-9]{1,3}\/[0-9]{1,2}$/;
const ORG_ID = /^o-[a-z0-9]{10,32}$/;
// AWS Organizations' answer for an account that belongs to no organization: an answer, not a failure.
const NOT_IN_ORGANIZATION = "AWSOrganizationsNotInUseException";
const OIDC_HOST = /^oidc\.eks\.[a-z0-9-]+\.amazonaws\.com\/id\/[A-Z0-9]{8,64}$/;
const ROLE_ARN = /^arn:aws[a-z-]*:iam::[0-9]{12}:role\/.+$/;
const SERVICE_ACCOUNT = /^system:serviceaccount:[a-z0-9-]{1,63}:[a-z0-9-]{1,63}$/;
const ROLE_NAME = /^[A-Za-z0-9+=,.@_-]{1,64}$/;
const HOSTNAME = /^[a-z0-9][a-z0-9.-]{2,251}[a-z0-9]$/;
const NODE_GROUP = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const RELEASE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
// The trail's group, at most the length the hub stack's TrailLogGroupName accepts: the read roles' boundary names it.
const LOG_GROUP = /^[A-Za-z0-9_./#-]{1,58}$/;
const SOURCE_PREFIX = /^([0-9]{1,3}\.){2,3}$/;
// The hub template's NoticeEmail pattern, without its empty form: a source always names an address.
const NOTICE_EMAIL = /^[^@\s"]{1,64}@[a-z0-9.-]{1,253}$/;
const OIDC_ARN = /^arn:aws[a-z-]*:iam::[0-9]{12}:oidc-provider\/.+$/;

const PROXIED_REGIONS = /^([a-z]{2}(-[a-z]+)+-[0-9]{1,2}(,[a-z]{2}(-[a-z]+)+-[0-9]{1,2})*)?$/;

export type EbsDefaultKeyRead = { ok: true; keyId: string } | { ok: false; why: string };

// What GetEbsDefaultKmsKeyId answers: the AWS managed key's alias when nobody chose one, else the key the account chose.
const AWS_MANAGED_EBS_KEY = "alias/aws/ebs";
const KMS_KEY_ARN =
  /^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:(?:key\/[A-Za-z0-9-]{1,128}|alias\/[A-Za-z0-9/_-]{1,250})$/;

const EbsDefaultKey = z.object({ KmsKeyId: z.string().optional() });

/** The account's default EBS key in the session's region, read through the setup door. */
export function ebsDefaultKeyReader(aws: SetupAws): () => Promise<EbsDefaultKeyRead> {
  return async () => {
    const read = await tried(() => aws.call("ec2", "GetEbsDefaultKmsKeyId", {}, EbsDefaultKey));
    return read.ok ? { ok: true, keyId: read.value.KmsKeyId ?? "" } : { ok: false, why: read.why };
  };
}

/**
 * The sentence the node-group card adds about the node volumes' key. With the AWS managed key, nothing. With a key the
 * account chose it names the key and the two statements its key policy must carry for the Auto Scaling service-linked
 * role (EC2 Auto Scaling user guide, "Required AWS KMS key policy for use with encrypted volumes"); without them every
 * node terminates at launch. Only a key ARN read back in shape is printed, never anything else.
 */
export function ebsDefaultKeySentence(read: EbsDefaultKeyRead, partition: string, account: string): string | null {
  if (read.ok && read.keyId.trim() === AWS_MANAGED_EBS_KEY) return null;
  if (!read.ok || !KMS_KEY_ARN.test(read.keyId.trim())) {
    return `this account's default EBS key could not be read${read.ok ? " (it read back in no key's shape)" : ` (${read.why})`}, so the step summary cannot say whether the node volumes' key lets EC2 Auto Scaling launch them`;
  }
  const role = `arn:${partition}:iam::${account}:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling`;
  return [
    `the node volumes are encrypted with this account's default EBS key ${read.keyId.trim()}, a key the account chose.`,
    `Unless it is the AWS managed aws/ebs key, its key policy must allow ${role}`,
    "kms:Encrypt, kms:Decrypt, kms:ReEncrypt*, kms:GenerateDataKey* and kms:DescribeKey, and kms:CreateGrant",
    'with the condition {"Bool":{"kms:GrantIsForAWSResource":true}}, or every node terminates at launch',
  ].join(" ");
}
const TOPIC_ARN = /^(|arn:aws[a-z-]*:sns:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]{1,256})$/;
const LIST_OF = (each: RegExp) => (value: string) => value.split(",").every((one) => each.test(one.trim()));

const Cluster = z.object({
  cluster: z
    .object({
      resourcesVpcConfig: z
        .object({
          vpcId: z.string().optional(),
          clusterSecurityGroupId: z.string().optional(),
          subnetIds: z.array(z.string()).optional(),
        })
        .optional(),
      identity: z.object({ oidc: z.object({ issuer: z.string().optional() }).optional() }).optional(),
      logging: z
        .object({
          clusterLogging: z
            .array(z.object({ types: z.array(z.string()).optional(), enabled: z.boolean().optional() }))
            .optional(),
        })
        .optional(),
    })
    .optional(),
});

const NatGateways = z.object({
  NatGateways: z
    .array(
      z.object({
        State: z.string().optional(),
        NatGatewayAddresses: z.array(z.object({ PublicIp: z.string().optional() })).optional(),
      }),
    )
    .optional(),
});

const Subnets = z.object({
  Subnets: z
    .array(
      z.object({
        SubnetId: z.string().optional(),
        AvailabilityZone: z.string().optional(),
        MapPublicIpOnLaunch: z.boolean().optional(),
      }),
    )
    .optional(),
});

const VpcEndpoints = z.object({
  VpcEndpoints: z
    .array(
      z.object({
        VpcEndpointId: z.string().optional(),
        ServiceName: z.string().optional(),
        VpcEndpointType: z.string().optional(),
        PrivateDnsEnabled: z.boolean().optional(),
        State: z.string().optional(),
        PolicyDocument: z.string().optional(),
        Groups: z.array(z.object({ GroupId: z.string().optional() })).optional(),
        RouteTableIds: z.array(z.string()).optional(),
        NetworkInterfaceIds: z.array(z.string()).optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});

const NetworkInterfaces = z.object({
  NetworkInterfaces: z
    .array(
      z.object({
        NetworkInterfaceId: z.string().optional(),
        SubnetId: z.string().optional(),
        InterfaceType: z.string().optional(),
        Attachment: z.object({ InstanceId: z.string().optional() }).optional(),
        Groups: z.array(z.object({ GroupId: z.string().optional() })).optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});

const Organization = z.object({ Organization: z.object({ Id: z.string().optional() }).optional() });

// A CloudTrail log-group ARN, split into the three facts the hub's condition depends on: which region the group is in,
// which account owns it, and what it is called.
const TRAIL_LOG_GROUP_ARN =
  /^arn:aws[a-z-]*:logs:([a-z0-9-]+):([0-9]{12}):log-group:([A-Za-z0-9_./#-]{1,512})(?::\*)?$/;

export const Trails = z.object({
  trailList: z.array(
    z.object({
      Name: z.string().optional(),
      TrailARN: z.string().optional(),
      HomeRegion: z.string().optional(),
      CloudWatchLogsLogGroupArn: z.union([z.literal(""), z.string().regex(TRAIL_LOG_GROUP_ARN)]).optional(),
      IsOrganizationTrail: z.boolean().optional(),
      IsMultiRegionTrail: z.boolean().optional(),
    }),
  ),
});

const Role = z.object({ Role: z.object({ RoleName: z.string() }) });
const RoleWithArn = z.object({ Role: z.object({ RoleName: z.string(), Arn: z.string() }) });
const AUDIT_LOG_GROUP = /^\/aws\/eks\/[0-9A-Za-z][A-Za-z0-9_-]{0,99}\/cluster$/;

// Keeps the three collections in step: a value not kept always leaves a sentence saying which read failed and why.
export class Found {
  readonly values = new Map<ParameterSource, string>();
  readonly provenance = new Map<ParameterSource, string>();
  readonly unread: Unread[] = [];

  keep(source: ParameterSource, value: string | undefined, ok: (v: string) => boolean, where: string): void {
    const v = (value ?? "").trim();
    if (!ok(v)) {
      this.unread.push({
        source,
        why:
          v === ""
            ? `${where} returned no value for it`
            : `${where} returned a value this parameter cannot take, so it was not used`,
      });
      return;
    }
    this.values.set(source, v);
    this.provenance.set(source, where);
  }

  missed(sources: readonly ParameterSource[], why: string): void {
    for (const s of sources) if (!this.values.has(s)) this.unread.push({ source: s, why });
  }

  done(): Resolution {
    return { values: this.values, provenance: this.provenance, unread: this.unread };
  }
}

// Every read this module makes, wrapped so that a denial costs one group of values and nothing else.
async function tried<T>(
  read: () => Promise<T>,
): Promise<{ ok: true; value: T } | { ok: false; why: string; code: string | null; iamEntityAbsent: boolean }> {
  try {
    return { ok: true, value: await read() };
  } catch (e) {
    // The seam's own error names its class, not the refusal; the AWS code is the word an operator can act on.
    const name = e instanceof AwsCallError ? e.code : e instanceof Error && e.name !== "Error" ? e.name : null;
    // Keep the code beside the diagnostic so an absence can be recognized without matching refusal prose.
    return {
      ok: false,
      why: name === null ? "the call failed" : `the call was refused (${name})`,
      code: e instanceof AwsCallError ? e.code : null,
      iamEntityAbsent: isIamEntityAbsent(e),
    };
  }
}

function wants(wanted: ReadonlySet<ParameterSource>, group: readonly ParameterSource[]): ParameterSource[] {
  return group.filter((s) => wanted.has(s));
}

const ClusterVersionAndSubnets = z.object({
  cluster: z
    .object({
      version: z.string().optional(),
      resourcesVpcConfig: z
        .object({ vpcId: z.string().optional(), subnetIds: z.array(z.string()).optional() })
        .optional(),
      identity: z.object({ oidc: z.object({ issuer: z.string().optional() }).optional() }).optional(),
    })
    .optional(),
});

const SubnetsWithRoutes = z.object({
  Subnets: z
    .array(
      z.object({
        SubnetId: z.string().optional(),
        VpcId: z.string().optional(),
        CidrBlock: z.string().optional(),
        AvailabilityZone: z.string().optional(),
        MapPublicIpOnLaunch: z.boolean().optional(),
      }),
    )
    .optional(),
});

const RouteTablesWithRoutes = z.object({
  RouteTables: z
    .array(
      z.object({
        RouteTableId: z.string().optional(),
        Associations: z.array(z.object({ Main: z.boolean().optional(), SubnetId: z.string().optional() })).optional(),
        Routes: z
          .array(
            z.object({
              DestinationCidrBlock: z.string().optional(),
              DestinationPrefixListId: z.string().optional(),
              NatGatewayId: z.string().optional(),
              GatewayId: z.string().optional(),
              State: z.string().optional(),
            }),
          )
          .optional(),
      }),
    )
    .optional(),
});

const NatGatewaysWithState = z.object({
  NatGateways: z
    .array(
      z.object({
        NatGatewayId: z.string().optional(),
        State: z.string().optional(),
        NatGatewayAddresses: z.array(z.object({ PublicIp: z.string().optional() })).optional(),
      }),
    )
    .optional(),
});

const Addon = z.object({
  addon: z.object({ addonName: z.string().optional(), configurationValues: z.string().optional() }).optional(),
});

// THE CLUSTER ACT'S THREE READS, and the rule that keeps a second run from deleting what the first one made.
/** The A05 parameter the node group's subnets are submitted as (tools/acts/a05.ts). */
const NODE_SUBNET_PARAMETER = "NodeSubnetIds";

async function resolveClusterAct(deps: ResolveDeps, nodeWanted: ParameterSource[], found: Found): Promise<void> {
  const { answers } = deps;
  const stackName = STACK_NAMES.cluster;
  // Refused for every way a value could reach EKS: a default, a --parameter, a stale answers.json or the stack's
  // carried value.
  const refuse = (sources: readonly ParameterSource[], why: string) => {
    for (const s of sources) {
      found.values.delete(s);
      found.provenance.delete(s);
      found.unread.push({ source: s, why, refuseDefault: true, refuseTyped: true });
    }
  };
  const existing = await tried(() => readExecutedStack(deps.aws, stackName));
  if (!existing.ok) {
    refuse(nodeWanted, `reading stack ${stackName}: ${existing.why}`);
    return;
  }
  if (existing.value !== null) {
    const where = `read from stack ${stackName}, which this step already created: its own parameter`;
    const p = existing.value.parameters;
    const take = (source: ParameterSource, key: string, ok: (v: string) => boolean) => {
      const value = (p[key] ?? "").trim();
      // Empty is the meaningful answer for all three: it is what says "this act creates it".
      if (!ok(value)) {
        found.unread.push({ source, why: `${where} ${key} is a value this parameter cannot take, so it was not used` });
        return;
      }
      found.values.set(source, value);
      found.provenance.set(
        source,
        value === ""
          ? `read from stack ${stackName}: this step created it, so the value stays empty and nothing is deleted`
          : `${where} ${key}`,
      );
    };
    if (nodeWanted.includes("clusterPrivateSubnetIds")) {
      take("clusterPrivateSubnetIds", "NodeSubnetIds", (v) => v === "" || LIST_OF(SUBNET_ID)(v));
    }
    if (nodeWanted.includes("clusterPodIdentityAddon")) {
      take("clusterPodIdentityAddon", "ExistingPodIdentityAddon", (v) => v === "" || v === POD_IDENTITY_ADDON);
    }
    if (nodeWanted.includes("clusterExistingOidcProviderArn")) {
      take("clusterExistingOidcProviderArn", "ExistingOidcProviderArn", (v) => v === "" || OIDC_ARN.test(v));
    }
    // The fixed attributes the stack holds are what an update submits unless they are typed (resolveKept), so they are
    // judged as such; one the step does not keep is judged against the template's default, as it always was.
    const stays: Record<string, string> = {};
    for (const key of Object.keys(NODE_GROUP_FIXED)) {
      const value = found.values.get(keptSource("cluster", key));
      if (value !== undefined) stays[key] = value;
    }
    const replaced = nodeGroupReplaced(p, { ...stays, ...deps.typed }, nodeGroupOf(answers));
    if (replaced !== null) {
      refuse(nodeWanted, `${where}s: ${replaced}`);
      return;
    }
  }

  const clusterWhere = `read from your cluster ${answers.cluster}`;
  const described = await tried(() =>
    deps.aws.call("eks", "DescribeCluster", { name: answers.cluster }, ClusterVersionAndSubnets),
  );
  if (!described.ok) {
    refuse(nodeWanted, `${clusterWhere}: ${described.why}`);
    return;
  }
  const c = described.value.cluster;
  // The two refusals the removed cluster check made, before anything is offered, so a cluster Warden will not run
  // on gets no node group, no add-on and no provider.
  const version = (c?.version ?? "").trim();
  const kube = judgeKubernetes(version, deps.servedVersions === undefined ? null : await deps.servedVersions());
  if (!kube.ok) {
    refuse(
      nodeWanted,
      `${clusterWhere}: its control plane runs ${kube.sentence}${kube.id === "CLUSTER_TOO_OLD" ? " Upgrade it, then run this step again." : ""}`,
    );
    return;
  }
  const cni = await tried(() =>
    deps.aws.call("eks", "DescribeAddon", { clusterName: answers.cluster, addonName: "vpc-cni" }, Addon),
  );
  // No vpc-cni add-on is an unmanaged CNI, which this act cannot see into and does not refuse (R9 says so).
  if (!cni.ok && cni.code !== "ResourceNotFoundException") {
    refuse(nodeWanted, `${clusterWhere}: reading its VPC CNI add-on ${cni.why}`);
    return;
  }
  if (cni.ok && !enforcesNetworkPolicy(cni.value.addon?.configurationValues)) {
    refuse(
      nodeWanted,
      `${clusterWhere}: its managed VPC CNI does not enforce NetworkPolicy; set enableNetworkPolicy to "true" on the vpc-cni add-on, then run this step again`,
    );
    return;
  }
  // Once the stack exists its own parameters stand for the add-on and the provider: reading the estate would find what
  // this stack created and the update would delete it.
  if (existing.value === null && nodeWanted.includes("clusterPodIdentityAddon")) {
    const read = await tried(() =>
      deps.aws.call("eks", "DescribeAddon", { clusterName: answers.cluster, addonName: POD_IDENTITY_ADDON }, Addon),
    );
    // A cluster with no such add-on answers ResourceNotFoundException, and that is the ordinary first install: empty
    // means this act installs it.
    const value = read.ok ? (read.value.addon?.addonName ?? "") : "";
    if (!read.ok && read.code !== "ResourceNotFoundException") {
      found.unread.push({ source: "clusterPodIdentityAddon", why: `${clusterWhere}: reading its add-ons ${read.why}` });
    } else {
      found.values.set("clusterPodIdentityAddon", value === POD_IDENTITY_ADDON ? POD_IDENTITY_ADDON : "");
      found.provenance.set(
        "clusterPodIdentityAddon",
        value === POD_IDENTITY_ADDON
          ? `${clusterWhere}: it already has the Pod Identity agent, which this step then leaves alone`
          : `${clusterWhere}: it has no Pod Identity agent, so this step installs one`,
      );
    }
  }
  if (existing.value === null && nodeWanted.includes("clusterExistingOidcProviderArn")) {
    const issuer = (c?.identity?.oidc?.issuer ?? "").replace(/^https:\/\//, "");
    if (!OIDC_HOST.test(issuer)) {
      found.unread.push({
        source: "clusterExistingOidcProviderArn",
        why: `${clusterWhere} reported no OIDC issuer, so its provider ARN could not be formed`,
      });
    } else {
      const arn = `arn:${deps.partition}:iam::${deps.account}:oidc-provider/${issuer}`;
      const got = await tried(() =>
        deps.aws.call("iam", "GetOpenIDConnectProvider", { OpenIDConnectProviderArn: arn }, z.unknown()),
      );
      // Only IAM's own "no such provider" means this act registers it. Any other failure is a read that failed: taken
      // as empty, the stack would create a provider that may exist, and CreateOpenIDConnectProvider would answer
      // EntityAlreadyExists and roll the stack back.
      if (!got.ok && !got.iamEntityAbsent) {
        found.unread.push({
          source: "clusterExistingOidcProviderArn",
          why: `read from IAM: whether ${answers.cluster}'s issuer is registered as ${arn} could not be read: ${got.why}`,
          refuseDefault: true,
        });
      } else {
        found.values.set("clusterExistingOidcProviderArn", got.ok ? arn : "");
        found.provenance.set(
          "clusterExistingOidcProviderArn",
          got.ok
            ? `read from IAM: ${answers.cluster}'s issuer is already registered as ${arn}, which this step then leaves alone`
            : `read from IAM: ${answers.cluster}'s issuer is not registered in this account, so this step registers it`,
        );
      }
    }
  }
  if (!nodeWanted.includes("clusterPrivateSubnetIds")) return;

  // The card names the subnet before anybody approves. Empty is legal and means the launch check chooses; what must
  // never happen is an operator typing one, which is exactly how a node group reached a public subnet.
  const typedIds = deps.typed?.[NODE_SUBNET_PARAMETER];
  const inForce = (typedIds ?? found.values.get("clusterPrivateSubnetIds") ?? "").trim();
  const held = inForce === "" ? [] : inForce.split(",").map((x) => x.trim());
  const vpcId = c?.resourcesVpcConfig?.vpcId ?? "";
  const clusterIds = c?.resourcesVpcConfig?.subnetIds ?? [];
  // A typed value, or a stack's own, is never replaced by a fresh choice (that would move the node group); it is only
  // held to the test. Empty means the launch check chooses, and needs no read.
  const keep = typedIds !== undefined || existing.value !== null;
  if (keep && held.length === 0) return;
  const ids = [...new Set([...clusterIds, ...held.filter((x) => SUBNET_ID.test(x))])];
  if (!VPC_ID.test(vpcId) || ids.length === 0) {
    refuse(
      ["clusterPrivateSubnetIds"],
      `${clusterWhere} reported no VPC or no subnets, so no private subnet could be offered`,
    );
    return;
  }
  const subnets = await tried(() => deps.aws.call("ec2", "DescribeSubnets", { SubnetIds: ids }, SubnetsWithRoutes));
  if (!subnets.ok) {
    refuse(["clusterPrivateSubnetIds"], `${clusterWhere}: reading its subnets ${subnets.why}`);
    return;
  }
  // ONE VPC-wide read, then the association resolved in memory.
  const tables = await tried(() =>
    callAllListed(
      deps.aws,
      "ec2",
      "DescribeRouteTables",
      { Filters: [{ Name: "vpc-id", Values: [vpcId] }] },
      RouteTablesWithRoutes,
      "RouteTables",
    ),
  );
  if (!tables.ok) {
    refuse(["clusterPrivateSubnetIds"], `read from VPC ${vpcId}: its route tables ${tables.why}`);
    return;
  }
  const gateways = await tried(() =>
    callAllListed(
      deps.aws,
      "ec2",
      "DescribeNatGateways",
      { Filter: [{ Name: "vpc-id", Values: [vpcId] }] },
      NatGatewaysWithState,
      "NatGateways",
    ),
  );
  if (!gateways.ok) {
    refuse(["clusterPrivateSubnetIds"], `read from VPC ${vpcId}: its NAT gateways ${gateways.why}`);
    return;
  }
  const routeTables: RouteTableFact[] = (tables.value.RouteTables ?? []).map((t) => ({
    id: t.RouteTableId ?? "",
    main: (t.Associations ?? []).some((a) => a.Main === true),
    subnetIds: (t.Associations ?? []).flatMap((a) => (a.SubnetId === undefined ? [] : [a.SubnetId])),
    routes: (t.Routes ?? []).map((r) => ({
      destination: r.DestinationCidrBlock ?? "",
      ...(r.DestinationPrefixListId === undefined ? {} : { prefixListId: r.DestinationPrefixListId }),
      ...(r.NatGatewayId === undefined ? {} : { natGatewayId: r.NatGatewayId }),
      ...(r.GatewayId === undefined ? {} : { gatewayId: r.GatewayId }),
      ...(r.State === undefined ? {} : { state: r.State }),
    })),
  }));
  const nats = new Map<string, NatFact>();
  for (const n of gateways.value.NatGateways ?? []) {
    const id = n.NatGatewayId ?? "";
    if (id === "") continue;
    nats.set(id, {
      id,
      state: n.State ?? "unknown",
      publicIps: (n.NatGatewayAddresses ?? []).flatMap((a) => (a.PublicIp === undefined ? [] : [a.PublicIp])),
    });
  }
  // Only a subnet of the cluster's own VPC: another VPC's subnet would be judged by this VPC's main route table.
  const verdicts = (subnets.value.Subnets ?? [])
    .filter((s) => SUBNET_ID.test(s.SubnetId ?? "") && s.VpcId === vpcId)
    .map((s) =>
      nodeSubnetVerdict(
        {
          id: s.SubnetId ?? "",
          cidr: s.CidrBlock ?? "",
          availabilityZone: s.AvailabilityZone ?? "",
          mapPublicIpOnLaunch: s.MapPublicIpOnLaunch === true,
        },
        routeTables,
        nats,
      ),
    );
  const passed = verdicts.filter((v): v is Extract<NodeSubnetVerdict, { ok: true }> => v.ok);
  if (keep) {
    const bad = held.filter((id) => !passed.some((v) => v.subnet.id === id));
    if (bad.length > 0) {
      const failed = verdicts.find((v) => !v.ok && v.subnet.id === bad[0]) as
        | Extract<NodeSubnetVerdict, { ok: false }>
        | undefined;
      const label = SUBNET_ID.test(bad[0] ?? "") ? bad[0] : "a value";
      refuse(
        ["clusterPrivateSubnetIds"],
        `read from VPC ${vpcId}: ${typedIds !== undefined ? "the typed" : `stack ${stackName}'s`} ${NODE_SUBNET_PARAMETER} names ${label}, which is not a private subnet of ${answers.cluster}'s VPC behind a working NAT gateway${failed === undefined ? "" : ` (${failed.why})`}`,
      );
    }
    return;
  }
  if (passed.length === 0) {
    const why = verdicts
      .filter((v) => !v.ok)
      .slice(0, 2)
      .map((v) => `${v.subnet.id} (${(v as Extract<NodeSubnetVerdict, { ok: false }>).why})`)
      .join("; ");
    refuse(
      ["clusterPrivateSubnetIds"],
      `read from VPC ${vpcId}: none of ${answers.cluster}'s subnets is private behind a working NAT gateway — ${why}`,
    );
    return;
  }
  const firstId = chooseNodeSubnet(passed);
  const first = passed.find((p) => p.subnet.id === firstId);
  const secondId = chooseNodeSubnet(passed.filter((p) => p.subnet.availabilityZone !== first?.subnet.availabilityZone));
  const chosen = [firstId, secondId].flatMap((id) => passed.filter((p) => p.subnet.id === id));
  found.values.set("clusterPrivateSubnetIds", chosen.map((p) => p.subnet.id).join(","));
  const routes = chosen.map(
    (p) =>
      `${p.subnet.id} (${p.subnet.availabilityZone}, ${p.subnet.cidr}, private via ${p.tableId}, NAT ${p.natId} ${p.natAddress})`,
  );
  found.provenance.set("clusterPrivateSubnetIds", `read from your cluster ${answers.cluster}: ${routes.join(", ")}`);
}

// The S3 path: both parameters decided together, because each is only true beside the other. The reused id joins the
// aws:SourceVpce lists that keep Warden's credentials on the estate, and S3 calls through a gateway carry no public
// source address, so a pinned endpoint that does not route the node subnets would deny every one of them.
const ENI_PAGES = 20;

async function resolveS3Path(
  deps: ResolveDeps,
  found: Found,
  wanted: ReadonlySet<ParameterSource>,
  vpcId: string,
): Promise<void> {
  const where = `read from VPC ${vpcId}`;
  const sources = wants(wanted, ["vpcRouteTableIds", "vpcS3EndpointId"]);
  const set = (source: ParameterSource, value: string, why: string) => {
    if (!wanted.has(source)) return;
    found.values.set(source, value);
    found.provenance.set(source, why);
  };
  // Which endpoints exist is the one read nothing may be guessed past: a guess could ask EC2 for a second route to the
  // same prefix list, or pin Warden to an endpoint that is not there.
  const endpointsRead = await tried(() =>
    callAllListed(
      deps.aws,
      "ec2",
      "DescribeVpcEndpoints",
      { Filters: [{ Name: "vpc-id", Values: [vpcId] }] },
      VpcEndpoints,
      "VpcEndpoints",
    ),
  );
  const hubRead = await tried(() => readExecutedStack(deps.aws, STACK_NAMES.hub));
  if (wanted.has(SHARED_REUSE) && deps.hosting === "eks") {
    const listed = endpointsRead.ok ? endpointsRead.value.VpcEndpoints : undefined;
    const cidrs = await tried(() => vpcCidrs(deps.aws, vpcId));
    const reach = await readEndpointReach(deps.aws, listed, cidrs.ok ? cidrs.value : undefined);
    const proof = sharedEndpointProof(deps.region, listed, reach);
    const ids = "ids" in proof ? proof.ids.join(",") : "";
    const supplied = deps.typed?.ReuseEndpointIds;
    const problem = !hubRead.ok
      ? "The installed hub could not be read. Restore the stack read before changing its network."
      : hubRead.value?.outputs.VpceIds && !hubRead.value.parameters.ReuseEndpointIds
        ? "The installed hub owns private endpoints. Use the documented removal path before installing this release."
        : "problem" in proof
          ? proof.problem
          : (deps.typed?.VpcId !== undefined && deps.typed.VpcId !== vpcId) ||
              (deps.typed?.Hosting !== undefined && deps.typed.Hosting !== "eks")
            ? "The hosting or VPC input differs from the EKS cluster's network."
            : supplied !== undefined && supplied !== ids
              ? "The supplied endpoint IDs differ from the qualified endpoints in the cluster's VPC."
              : null;
    if (problem !== null) {
      found.unread.push({
        source: SHARED_REUSE,
        why: problem,
        code: raiseSetupRefusal(SHARED_ENDPOINTS, "PREFLIGHT"),
        refuseDefault: true,
        refuseTyped: true,
      });
      return;
    }
    found.values.set(SHARED_REUSE, ids);
    found.provenance.set(
      SHARED_REUSE,
      `${where}: available interface endpoints with existing private DNS and full-access endpoint policies`,
    );
  }
  const reuseRefusal = interfaceReuseRefusal(interfaceReuseIds(deps), endpointsRead, where);
  if (reuseRefusal !== null) {
    for (const source of sources)
      found.unread.push({ source, ...reuseRefusal, refuseDefault: true, refuseTyped: true });
    return;
  }
  if (!endpointsRead.ok || !hubRead.ok) {
    const why = !endpointsRead.ok
      ? `${where}: its endpoints ${endpointsRead.why}`
      : `reading stack ${STACK_NAMES.hub}: ${(hubRead as { why: string }).why}`;
    found.missed(sources, why);
    return;
  }
  const hub = hubRead.value;
  const ownIds = new Set(
    (hub?.outputs.VpceIds ?? "")
      .split(",")
      .map((x) => x.trim())
      .filter((x) => VPCE_ID.test(x)),
  );
  const dnsTaken =
    wanted.has(SHARED_REUSE) && deps.hosting === "eks"
      ? null
      : privateDnsTaken(interfaceReuseIds(deps), endpointsRead.value, ownIds, deps.region, where);
  if (dnsTaken !== null) {
    for (const source of sources) found.unread.push({ source, ...dnsTaken, refuseDefault: true, refuseTyped: true });
    return;
  }
  const carriedReuse = (hub?.parameters.ReuseS3EndpointId ?? "").trim();
  const endpoints = (endpointsRead.value.VpcEndpoints ?? [])
    .filter((e) => VPCE_ID.test(e.VpcEndpointId ?? ""))
    .map((e) => ({
      id: e.VpcEndpointId ?? "",
      type: e.VpcEndpointType ?? "",
      serviceName: e.ServiceName ?? "",
      state: e.State ?? "",
      routeTableIds: e.RouteTableIds ?? [],
      networkInterfaceIds: e.NetworkInterfaceIds ?? [],
    }));
  // The hub's own S3 endpoint is the gateway it created: named in its VpceIds output while it reused none.
  const { foreign, ownEndpointEnis } = classifyS3Endpoints(endpoints, ownIds, carriedReuse);
  const shared = deps.hosting === "eks" && (wanted.has(SHARED_REUSE) || deps.planSharedNetwork === true);
  const plannedSubnets =
    deps.planSharedNetwork === true && shared ? found.values.get("clusterPrivateSubnetIds") : undefined;
  const verdict = await proveWardenOnly(deps, vpcId, foreign, ownEndpointEnis, plannedSubnets, shared);
  const plan = planS3Path(
    verdict,
    hub === null ? null : { routeTableIds: hub.parameters.RouteTableIds, reuseS3EndpointId: carriedReuse },
    foreign,
  );
  switch (plan.kind) {
    case "create": {
      const tables = plan.tables.join(", ");
      set(
        "vpcRouteTableIds",
        plan.routeTableIds,
        `${where}: ${tables} carry nothing but Warden's own interfaces, so this step creates an S3 gateway endpoint on ${plan.tables.length === 1 ? "that route table" : "those route tables"} alone; its policy limits Warden's own roles and leaves every other caller as no endpoint would`,
      );
      set(
        "vpcS3EndpointId",
        plan.reuseS3EndpointId,
        `${where}: this step creates Warden's own S3 gateway endpoint on ${tables}, so it reuses none`,
      );
      return;
    }
    // A proof that could not be read is not a refusal: what the hub stack has stays.
    case "keep": {
      const kept = `kept as stack ${STACK_NAMES.hub} has it, because the proof could not be read (${plan.why})`;
      set("vpcRouteTableIds", plan.routeTableIds, `${where}: ${kept}`);
      set("vpcS3EndpointId", plan.reuseS3EndpointId, `${where}: ${kept}`);
      return;
    }
    case "not_read":
      found.missed(sources, `${where}: ${plan.why}, so which route tables carry Warden's S3 traffic is not known`);
      return;
    case "several_gateways":
      found.missed(
        sources,
        `${where}: Warden's node subnets route S3 through more than one gateway endpoint (${plan.endpointIds.join(", ")}), and the hub can pin only one`,
      );
      return;
    case "none": {
      const reused = plan.reuseS3EndpointId;
      set(
        "vpcRouteTableIds",
        plan.routeTableIds,
        `${where}: no route table is proved to carry only Warden's interfaces (${plan.why}), so this step attaches no S3 gateway endpoint to any route table`,
      );
      set(
        "vpcS3EndpointId",
        reused,
        reused === ""
          ? `${where}: no S3 gateway endpoint routes Warden's node subnets (${plan.nodeTables.join(", ")}) and none is created, so Warden's S3 calls keep the VPC's existing path`
          : `${where}: Warden's node subnets (${plan.nodeTables.join(", ")}) already route S3 privately through ${reused}, which this step reuses and leaves its policy as it is`,
      );
      return;
    }
  }
}

// An S3 endpoint in ReuseEndpointIds would put a customer's S3 path under the interface-endpoint watcher, so it refuses
// the act (never moved to ReuseS3EndpointId, which only the VPC's routes decide). A listing not read whole never passes.
const SHARED_REUSE = keptSource("hub", "ReuseEndpointIds");
const REUSE_IN_INTERFACE_LIST = "REUSE_ENDPOINT_IDS_NAMES_S3";
const S3_GLOBAL_ACCESS_POINT = "com.amazonaws.s3-global.accesspoint";

function interfaceReuseIds(deps: ResolveDeps): string[] {
  return (deps.typed?.ReuseEndpointIds ?? "")
    .split(",")
    .map((x) => x.trim())
    .filter((x) => x !== "");
}

// S3's endpoint services: <prefix>.<region>.s3 (gateway and interface), its FIPS interface <prefix>.<region>.s3-fips,
// <prefix>.<region>.s3express (directory buckets) and the Multi-Region Access Points'
// com.amazonaws.s3-global.accesspoint.
const S3_SERVICE_LABELS: ReadonlySet<string> = new Set(["s3", "s3-fips", "s3express"]);
function isS3Service(name: string): boolean {
  return S3_SERVICE_LABELS.has(name.split(".").at(-1) ?? "") || name === S3_GLOBAL_ACCESS_POINT;
}

function interfaceReuseRefusal(
  ids: readonly string[],
  read: Awaited<ReturnType<typeof tried<z.infer<typeof VpcEndpoints>>>>,
  where: string,
): { why: string; code?: string } | null {
  if (ids.length === 0) return null;
  const unknown = (why: string) => ({
    why: `${where}: ${why}, so whether ReuseEndpointIds names an S3 endpoint is not known`,
  });
  if (!read.ok) return unknown(`its endpoints ${read.why}`);
  const listed = read.value.VpcEndpoints ?? [];
  for (const id of ids) {
    const e = listed.find((x) => x.VpcEndpointId === id);
    if (e === undefined) continue;
    const service = e.ServiceName ?? "";
    if (!isS3Service(service)) continue;
    const type = e.VpcEndpointType ?? "VPC";
    return {
      code: raiseSetupRefusal(REUSE_IN_INTERFACE_LIST, "PREFLIGHT"),
      why: `${where}: ReuseEndpointIds names ${id}, ${/^[aeiou]/i.test(type) ? "an" : "a"} ${type} endpoint for ${service}. That list is for the interface endpoints the hub reuses; an S3 endpoint belongs in ReuseS3EndpointId, which setup reads from the VPC itself. Take ${id} out of ReuseEndpointIds and run this step again`,
    };
  }
  // EC2 answers an empty token when nothing is left to list.
  if ((read.value.NextToken ?? "") !== "" && ids.some((id) => !listed.some((x) => x.VpcEndpointId === id)))
    return unknown("its endpoints read back in more than one page and setup read the first");
  return null;
}

function privateDnsTaken(
  reuse: readonly string[],
  listed: z.infer<typeof VpcEndpoints>,
  own: ReadonlySet<string>,
  region: string,
  where: string,
): { why: string; code: string } | null {
  if (reuse.length > 0) return null;
  const hub = hubPrivateDnsServices(region);
  const taken = (listed.VpcEndpoints ?? []).filter(
    (e) =>
      e.VpcEndpointType === "Interface" &&
      e.PrivateDnsEnabled === true &&
      VPCE_ID.test(e.VpcEndpointId ?? "") &&
      !own.has(e.VpcEndpointId ?? "") &&
      !/^(deleting|deleted|rejected|failed)$/i.test(e.State ?? "") &&
      hub.has((e.ServiceName ?? "").split(".").at(-1) ?? ""),
  );
  if (taken.length === 0) return null;
  const ids = taken.map((e) => e.VpcEndpointId ?? "");
  const required = [...hub].sort();
  const missing = required.filter((service) => !taken.some((e) => e.ServiceName?.endsWith(`.${service}`)));
  const remaining = listed.NextToken
    ? "The endpoint list is incomplete. Check the remaining pages before creating endpoints."
    : missing.length
      ? `Still needed for private DNS: ${missing.join(", ")}.`
      : "";
  return {
    code: raiseSetupRefusal("ENDPOINT_DNS_TAKEN", "APPROVED"),
    why: `${where}: ${taken.map((e) => `${e.VpcEndpointId} (${(e.ServiceName ?? "").split(".").at(-1)})`).join(", ")} already ${taken.length === 1 ? "serves" : "serve"} private DNS for a service the hub creates its own endpoint for, and AWS refuses a second one in the same VPC, so the hub would fail and roll back. Run this step again with ReuseEndpointIds naming the endpoints to reuse (${ids.join(",")} among them); the hub then creates none of the rest, so name one for every required service: ${required.join(", ")}. ${remaining} Or turn their private DNS off if nothing else relies on it`,
  };
}

/** At most ENDPOINT_ZONES, the node's first: one zone can fail and the other still answers. */
export function endpointZones(zones: readonly string[], nodeZones: ReadonlySet<string>): string[] {
  const sorted = [...zones].sort();
  return [...sorted.filter((z) => nodeZones.has(z)), ...sorted.filter((z) => !nodeZones.has(z))].slice(
    0,
    ENDPOINT_ZONES,
  );
}

async function nodeSubnetIdsOf(deps: ResolveDeps): Promise<string[]> {
  const cluster = await tried(() => readStack(deps.aws, STACK_NAMES.cluster));
  if (!cluster.ok || cluster.value === null) return [];
  return (cluster.value.parameters.NodeSubnetIds ?? "")
    .split(",")
    .map((x) => x.trim())
    .filter((x) => SUBNET_ID.test(x));
}

// With no VPC read, the S3 path above never ran and a typed ReuseEndpointIds was judged by nothing: its sources are
// held, so the act is not submitted with the list unjudged.
function holdUnjudgedReuse(deps: ResolveDeps, found: Found, sources: readonly ParameterSource[]): void {
  if (interfaceReuseIds(deps).length === 0) return;
  for (const source of sources) {
    found.values.delete(source);
    found.provenance.delete(source);
    const at = found.unread.findIndex((u) => u.source === source);
    const held: Unread = {
      source,
      why: `${at === -1 ? "the cluster's VPC was not read" : found.unread[at]?.why}, so whether ReuseEndpointIds names an S3 endpoint is not known`,
      refuseDefault: true,
      refuseTyped: true,
    };
    if (at === -1) found.unread.push(held);
    else found.unread[at] = held;
  }
}

async function proveWardenOnly(
  deps: ResolveDeps,
  vpcId: string,
  foreign: readonly GatewayFact[],
  ownEndpointEnis: ReadonlySet<string>,
  plannedSubnets: string | undefined,
  shared: boolean,
): Promise<S3Proof> {
  const unread = (why: string, nodeTables: string[] | null = null): S3Proof => ({ kind: "unread", why, nodeTables });
  const cluster = await tried(async () => {
    if (!plannedSubnets) return readExecutedStack(deps.aws, STACK_NAMES.cluster);
    const held = await readStack(deps.aws, STACK_NAMES.cluster, undefined, { conclusive: true });
    return held?.status === "REVIEW_IN_PROGRESS" ? null : held;
  });
  if (!cluster.ok) return unread(`reading stack ${STACK_NAMES.cluster} ${cluster.why}`);
  if (cluster.value === null && !plannedSubnets) return unread(`stack ${STACK_NAMES.cluster} does not exist`);
  const nodeSubnetIds = (
    cluster.value === null ? (plannedSubnets ?? "") : (cluster.value.parameters.NodeSubnetIds ?? "")
  )
    .split(",")
    .map((x) => x.trim())
    .filter((x) => x !== "");
  if (nodeSubnetIds.some((x) => !SUBNET_ID.test(x)))
    return unread(`stack ${STACK_NAMES.cluster} names a malformed subnet`);
  const nodeGroup = (cluster.value?.parameters.NodeGroupName ?? "").trim() || nodeGroupOf(deps.answers);
  const tablesRead = await tried(() =>
    callAllListed(
      deps.aws,
      "ec2",
      "DescribeRouteTables",
      { Filters: [{ Name: "vpc-id", Values: [vpcId] }] },
      RouteTablesWithRoutes,
      "RouteTables",
    ),
  );
  if (!tablesRead.ok) return unread(`its route tables ${tablesRead.why}`);
  const tables: TableFact[] = [];
  for (const t of tablesRead.value.RouteTables ?? []) {
    const id = t.RouteTableId ?? "";
    const subnetIds = (t.Associations ?? []).flatMap((a) => (a.SubnetId === undefined ? [] : [a.SubnetId]));
    if (!ROUTE_TABLE_ID.test(id) || subnetIds.some((x) => !SUBNET_ID.test(x)))
      return unread("a route table read back malformed");
    tables.push({ id, main: (t.Associations ?? []).some((a) => a.Main === true), subnetIds });
  }
  const nodeTables = nodeTablesOf(tables, nodeSubnetIds);
  if (nodeTables === null || (shared && nodeTables.length === 0))
    return unread("a Warden node subnet has no route table");
  if (shared) return { kind: "refused", why: "this shared VPC keeps its existing routes", nodeTables };
  const candidateSubnets = [
    ...new Set(tables.filter((t) => t.subnetIds.some((x) => nodeSubnetIds.includes(x))).flatMap((t) => t.subnetIds)),
  ];
  const facts = {
    tables,
    nodeSubnetIds,
    foreignRoutedTables: new Set(foreign.flatMap((e) => e.routeTableIds)),
    ownEndpointEnis,
    cluster: deps.answers.cluster,
    nodeGroup,
    enis: null as EniFact[] | null,
    instanceTags: null as ReadonlyMap<string, Readonly<Record<string, string>>> | null,
    wardenGroups: null as ReadonlySet<string> | null,
  };
  // The structural half first: a shared table is refused without reading a single interface.
  const structural = wardenOnlyTables({ ...facts, enis: [], instanceTags: new Map(), wardenGroups: new Set() });
  if (structural.tables.length === 0) return proofOf(structural, nodeTables);
  const enis: EniFact[] = [];
  let token: string | undefined;
  for (let page = 0; ; page++) {
    if (page === ENI_PAGES)
      return unread("Warden's node subnets hold more network interfaces than setup reads", nodeTables);
    const read = await tried(() =>
      deps.aws.call(
        "ec2",
        "DescribeNetworkInterfaces",
        {
          Filters: [{ Name: "subnet-id", Values: candidateSubnets }],
          MaxResults: 1000,
          ...(token === undefined ? {} : { NextToken: token }),
        },
        NetworkInterfaces,
      ),
    );
    if (!read.ok) return unread(`the network interfaces in Warden's node subnets ${read.why}`, nodeTables);
    for (const n of read.value.NetworkInterfaces ?? []) {
      const id = n.NetworkInterfaceId ?? "";
      const subnetId = n.SubnetId ?? "";
      const instanceId = n.Attachment?.InstanceId ?? null;
      const groupIds = (n.Groups ?? []).map((g) => g.GroupId ?? "");
      if (
        !ENI_ID.test(id) ||
        !SUBNET_ID.test(subnetId) ||
        (instanceId !== null && !INSTANCE_ID.test(instanceId)) ||
        groupIds.some((g) => !SG_ID.test(g))
      ) {
        return unread("a network interface read back malformed", nodeTables);
      }
      enis.push({ id, subnetId, interfaceType: n.InterfaceType ?? "", instanceId, groupIds });
    }
    token = read.value.NextToken;
    if (token === undefined || token === "") break;
  }
  const ids = [...new Set(enis.flatMap((e) => (e.instanceId === null ? [] : [e.instanceId])))];
  let instanceTags: ReadonlyMap<string, Readonly<Record<string, string>>> | null = new Map();
  if (ids.length > 0) {
    const read = deps.instanceTags === undefined ? null : await deps.instanceTags(ids).catch(() => null);
    instanceTags = read?.ok ? read.tags : null;
  }
  let wardenGroups: ReadonlySet<string> | null = new Set();
  if (enis.some((e) => e.instanceId === null && !ownEndpointEnis.has(e.id))) {
    const read = deps.wardenGroups === undefined ? null : await deps.wardenGroups().catch(() => null);
    wardenGroups = read?.ok ? read.ids : null;
  }
  return proofOf(wardenOnlyTables({ ...facts, enis, instanceTags, wardenGroups }), nodeTables);
}

// The node volumes' key is a sentence, not a refusal: reading the key policy would need a KMS grant the install does not
// otherwise need, so the card says what must hold and the operator checks it.
async function sayEbsDefaultKey(deps: ResolveDeps, found: Found): Promise<void> {
  const said = found.provenance.get("clusterPrivateSubnetIds");
  if (said === undefined || deps.ebsDefaultKey === undefined) return;
  const read: EbsDefaultKeyRead = await deps
    .ebsDefaultKey()
    .catch(() => ({ ok: false as const, why: "the call failed" }));
  const sentence = ebsDefaultKeySentence(read, deps.partition, deps.account);
  if (sentence !== null) found.provenance.set("clusterPrivateSubnetIds", `${said}. Also: ${sentence}`);
}

// The install's id: the one A02 drew into wardensec-base, held to every other Warden stack here (install-id.ts). Never
// drawn here, and never typed: a typed id that is not the base's is refused, as is every act when it cannot be read.
async function resolveInstallId(deps: ResolveDeps, found: Found): Promise<void> {
  const read = await readInstallId(async (stack) => {
    const s = await readStack(deps.aws, stack);
    return s === null ? null : { status: s.status, parameters: s.parameters };
  });
  if (!read.ok) {
    found.unread.push({ source: "installId", why: read.why, refuseDefault: true, refuseTyped: true });
    return;
  }
  const typed = deps.typed?.InstallId;
  if (typed !== undefined && typed !== read.installId) {
    found.unread.push({
      source: "installId",
      why: `${INSTALL_ID_HOME} carries install ${read.installId}, and a step never takes another: leave InstallId untyped`,
      refuseTyped: true,
    });
    return;
  }
  found.values.set("installId", read.installId);
  found.provenance.set("installId", read.where);
}

// The authority bucket's generation, from the hub stack. Unread, the act submits nothing and the default applies, which
// the change-set gate still refuses wherever it would replace a bucket.
const AUTHORITY_GENERATION = /^(0[1-9]|[1-9][0-9])$/;

async function resolveAuthorityGeneration(deps: ResolveDeps, found: Found): Promise<void> {
  const stackName = STACK_NAMES.hub;
  const read = await tried(() => readExecutedStack(deps.aws, stackName));
  if (!read.ok) {
    found.unread.push({
      source: "authorityGeneration",
      why: `reading stack ${stackName}: ${read.why}, so nothing here can say which generation its ledger bucket is at. This step submits none, CloudFormation applies the default 01, and the change-set gate stops the step if that would replace the bucket`,
    });
    return;
  }
  if (read.value === null) {
    found.values.set("authorityGeneration", "01");
    found.provenance.set(
      "authorityGeneration",
      `read from CloudFormation: ${stackName} does not exist, so this is a first install and its ledger bucket starts at generation 01`,
    );
    return;
  }
  const carried = read.value.parameters.AuthorityGeneration;
  if (carried === undefined) {
    found.values.set("authorityGeneration", "01");
    found.provenance.set(
      "authorityGeneration",
      `read from stack ${stackName}: it carries no AuthorityGeneration, so it predates the ledger bucket and this step creates the bucket at generation 01`,
    );
    return;
  }
  found.keep(
    "authorityGeneration",
    carried,
    (v) => AUTHORITY_GENERATION.test(v),
    `read from stack ${stackName}: this step keeps the ledger bucket at the generation the stack already has. A new approver set is a decision approvers and the infrastructure owner make together: type --parameter AuthorityGeneration=<NN>, and the change-set gate refuses the bucket replacement it is`,
  );
}

// THE NOTARY'S CODE.
const NOTARY_SOURCES: readonly (readonly [ParameterSource, string, RegExp])[] = [
  ["notaryReleaseBucket", "ReleaseBucket", /^([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])?$/],
  ["notaryRelease", "Release", /^([A-Za-z0-9][A-Za-z0-9._-]{0,62})?$/],
  ["notaryCodeVersion", "NotaryCodeVersion", /^([A-Za-z0-9._+/=-]{1,80})?$/],
  // The checks function's code, kept for the same reason.
  ["checksCodeVersion", "ChecksCodeVersion", /^([A-Za-z0-9._+/=-]{1,80})?$/],
  // The advisory fetch function's code, kept for the same reason.
  ["advisoriesCodeVersion", "AdvisoriesCodeVersion", /^([A-Za-z0-9._+/=-]{1,80})?$/],
  ["notaryReleaseSha256", "ReleaseSha256", /^([0-9a-f]{64})?$/],
  ["notaryKernelSha256", "KernelSha256", /^([0-9a-f]{64})?$/],
];

// With a verified release, the notary's family is derived from it, not kept from the hub stack.
const CODE_ZIPS: Readonly<Partial<Record<ParameterSource, string>>> = {
  notaryCodeVersion: "wardensec-notary.zip",
  checksCodeVersion: "wardensec-checks.zip",
  advisoriesCodeVersion: "wardensec-advisories.zip",
};

// DEFEND'S STATEMENTS.
async function resolveDefendEnabled(deps: ResolveDeps, found: Found): Promise<void> {
  const stackName = STACK_NAMES.hub;
  const read = await tried(() => readExecutedStack(deps.aws, stackName));
  if (!read.ok) {
    found.unread.push({
      source: "defendEnabled",
      why: `reading stack ${stackName}: ${read.why}, so its Defend access policy could not be read. Submitting the default "no" would remove Defend's bucket statements; type --parameter DefendEnabled=<yes|no> to say which`,
      refuseDefault: true,
    });
    return;
  }
  const carried = read.value === null ? "" : (read.value.parameters.DefendEnabled ?? "").trim();
  if (!/^(|yes|no)$/.test(carried)) {
    found.unread.push({
      source: "defendEnabled",
      why: `read from stack ${stackName}: DefendEnabled is a value this parameter cannot take, so it was not used`,
      refuseDefault: true,
    });
    return;
  }
  // A17 makes the Defend stack; the next hub act turns the statements on, because the verifier they admit and the alias
  // the bucket notifies now exist (S3 refuses a notification whose target cannot be invoked). Only a stack that is
  // there and settled counts: a failed read keeps the hub as it is.
  if (carried !== "yes") {
    const defend = await tried(() => readExecutedStack(deps.aws, STACK_NAMES.defend));
    const live =
      defend.ok &&
      defend.value !== null &&
      defend.value.name === STACK_NAMES.defend &&
      /^(CREATE|UPDATE)_COMPLETE$/.test(defend.value.status);
    if (live) {
      found.values.set("defendEnabled", "yes");
      found.provenance.set(
        "defendEnabled",
        `read from stack ${STACK_NAMES.defend}: the stack was read, so this step adds its bucket statements for the verifier`,
      );
      return;
    }
  }
  found.values.set("defendEnabled", carried === "" ? "no" : carried);
  found.provenance.set(
    "defendEnabled",
    carried === "yes"
      ? `read from stack ${stackName}: this step keeps the bucket statements for the Defend verifier`
      : `read from ${read.value === null ? "CloudFormation" : `stack ${stackName}`}: this step leaves the verifier bucket statements disabled`,
  );
}

// Values only another act sets, carried forward. Absent from a stack that exists, a value starts off, unless the entry
// names a sibling key: then it starts off only where that key is empty, and is refused otherwise.
const CARRIED_SOURCES: readonly (readonly [ParameterSource, string, string, RegExp, string, string?])[] = [
  ["clusterDefendEnabled", STACK_NAMES.cluster, "DefendEnabled", /^(|yes|no)$/, "no"],
  ["clusterVerifierSecurityGroupId", STACK_NAMES.cluster, "VerifierSecurityGroupId", /^(sg-[0-9a-f]{8,17})?$/, ""],
  [
    "agentModelArns",
    STACK_NAMES.hub,
    "AgentModelArns",
    /^(arn:[a-z0-9-]+:bedrock:[A-Za-z0-9:/._-]+(,arn:[a-z0-9-]+:bedrock:[A-Za-z0-9:/._-]+)*)?$/,
    "",
  ],
  // The foundation models only a chosen profile reaches: every one is a profile's destination, so the list is empty
  // wherever AgentModelArns is. A hub that pins models and lacks it cannot say what it is: an empty list would leave the
  // profile calls refused, so it is refused rather than submitted. Foundation-model ARNs only, at most the cap both
  // lists share (32).
  [
    "agentRoutedModelArns",
    STACK_NAMES.hub,
    "AgentRoutedModelArns",
    /^(arn:aws(-[a-z]+)*:bedrock:([a-z]{2}(-[a-z]+)+-[0-9])?::foundation-model\/[A-Za-z0-9._:-]{1,128}(,arn:aws(-[a-z]+)*:bedrock:([a-z]{2}(-[a-z]+)+-[0-9])?::foundation-model\/[A-Za-z0-9._:-]{1,128}){0,31})?$/,
    "",
    "AgentModelArns",
  ],
  [
    "workloadEgressHosts",
    STACK_NAMES.hub,
    "WorkloadEgressHosts",
    /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+(,[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+)*)?$/,
    "",
  ],
  // carried as the gate left them; a first install has the sensor on (the template's default) and no channel.
  ["flowLogsSensor", STACK_NAMES.hub, "FlowLogsSensor", /^(|on|off)$/, "on"],
  // the advisory fetch cadence the gate derives (intel.advisories.fetch); the release's default before it does.
  ["advisoriesFetch", STACK_NAMES.hub, "AdvisoriesFetch", /^(|live|hourly|daily|on_request)$/, "live"],
  // the optional SBOM export, off by the release's default before the gate derives it.
  ["sbomExport", STACK_NAMES.hub, "SbomExport", /^(|yes|no)$/, "no"],
  ["sbomAdminAccount", STACK_NAMES.hub, "SbomAdminAccount", /^([0-9]{12})?$/, ""],
  // the A17 readback only the install service records; empty until a person typed yes at A17.
  ["a17Readback", STACK_NAMES.hub, "A17Readback", /^([0-9a-f]{64})?$/, ""],
  [
    "alertTopicSubscriptions",
    STACK_NAMES.hub,
    "AlertTopicSubscriptions",
    /^(|[^@\s",]{1,64}@[a-z0-9.-]{1,253}(,[^@\s",]{1,64}@[a-z0-9.-]{1,253})*)$/,
    "",
  ],
  [
    "noticeTopicSubscriptions",
    STACK_NAMES.hub,
    "NoticeTopicSubscriptions",
    /^(|[^@\s",]{1,64}@[a-z0-9.-]{1,253}(,[^@\s",]{1,64}@[a-z0-9.-]{1,253})*)$/,
    "",
  ],
  [
    "webhookHosts",
    STACK_NAMES.hub,
    "WebhookHosts",
    /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+(,[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+)*)?$/,
    "",
  ],
];

// ---- the approver's own choices, read back from the step's stack ----

// The two readers below judge a run by the value it WOULD submit, so they see the stack's value where nobody typed one.
// ReuseEndpointIds is the interface endpoints the hub reuses: left out, the hub's own endpoints would look like ones
// another owner holds. The node group's fixed attributes are judged against the stack in resolveClusterAct.
function withKeptReuse(deps: ResolveDeps, found: Found): ResolveDeps {
  const kept = found.values.get(keptSource("hub", "ReuseEndpointIds"));
  if (kept === undefined || deps.typed?.ReuseEndpointIds !== undefined) return deps;
  return { ...deps, typed: { ...deps.typed, ReuseEndpointIds: kept } };
}

/**
 * A step leaves the parameters an approver chose to the template's default on a first install, and CloudFormation applies
 * that default to an update too: said nothing, a stack run again goes back to it. So each of them is read from the stack
 * the step already made and submitted as it is. Only the person who types it on this run changes it (the card then
 * shows the change); only a stack that is not there, or does not carry the parameter yet, takes the template's default.
 * A stack that cannot be read is not guessed at: the step is refused until it can be, or the value is typed.
 */
async function resolveKept(
  deps: ResolveDeps,
  found: Found,
  wanted: ReadonlySet<ParameterSource>,
): Promise<ResolveDeps> {
  const reads = new Map<KeptStack, ReturnType<typeof readKept>>();
  const readKept = (stack: KeptStack) =>
    tried(() => readExecutedStack(deps.aws, STACK_NAMES[stack], stack === "hubGlobal" ? GLOBAL_REGION : undefined));
  for (const source of wanted) {
    const kept = parseKeptSource(source);
    if (kept === null) continue;
    const { stack, parameter } = kept;
    const stackName = STACK_NAMES[stack];
    const pending = reads.get(stack) ?? readKept(stack);
    reads.set(stack, pending);
    const read = await pending;
    if (!read.ok) {
      found.unread.push({
        source,
        why: `reading stack ${stackName}: ${read.why}, so nothing here can say what its ${parameter} is. Submitting the template's default would change what an approver chose; type --parameter ${parameter}=<value> to say what it is`,
        refuseDefault: true,
      });
      continue;
    }
    if (read.value === null) {
      found.provenance.set(
        source,
        `read from CloudFormation: ${stackName} does not exist, so ${parameter} takes the template's default`,
      );
      continue;
    }
    const value = read.value.parameters[parameter];
    if (value === undefined) {
      found.provenance.set(
        source,
        `read from stack ${stackName}: it has no ${parameter} yet, so ${parameter} takes the template's default`,
      );
      continue;
    }
    if (value === MASKED_PARAMETER) {
      found.unread.push({
        source,
        why: `read from stack ${stackName}: CloudFormation does not report ${parameter}, so nothing here can say what it is. Type --parameter ${parameter}=<value> to say what it is`,
        refuseDefault: true,
      });
      continue;
    }
    found.values.set(source, value);
    found.provenance.set(source, `read from stack ${stackName}: this step keeps the ${parameter} it already has`);
  }
  return withKeptReuse(deps, found);
}

async function resolveCarried(deps: ResolveDeps, found: Found, wanted: ReadonlySet<ParameterSource>): Promise<void> {
  const reads = new Map<string, ReturnType<typeof readOnce>>();
  const readOnce = (stackName: string) => tried(() => readExecutedStack(deps.aws, stackName));
  for (const [source, stackName, key, pattern, off, beside] of CARRIED_SOURCES) {
    if (!wanted.has(source)) continue;
    const noModel = stackName === STACK_NAMES.hub && unavailableModelParameter("hub", key);
    if (noModel && deps.typed?.[key]) {
      found.unread.push({ source, why: LEGACY_MODEL_PARAMETER, refuseDefault: true, refuseTyped: true });
      continue;
    }
    const pending = reads.get(stackName) ?? readOnce(stackName);
    reads.set(stackName, pending);
    const read = await pending;
    if (!read.ok && noModel) {
      found.unread.push({
        source,
        why: `Could not read ${stackName} to plan removal of any model grant.`,
        refuseDefault: true,
        refuseTyped: true,
      });
      continue;
    }
    if (!read.ok) {
      found.unread.push({
        source,
        why: `reading stack ${stackName}: ${read.why}, so nothing here can say what its ${key} is. Submitting the default would remove what another step set; type --parameter ${key}=<value> to say what it is`,
        refuseDefault: true,
      });
      continue;
    }
    const live = read.value?.parameters;
    if (!noModel && live !== undefined && live[key] === undefined && beside !== undefined) {
      if ((live[beside] ?? "").trim() !== "") {
        found.unread.push({
          source,
          why: `read from stack ${stackName}: it has no ${key} beside its ${beside}, so nothing here can say what it is. Submitted empty, it would refuse calls its ${beside} means to allow; type --parameter ${key}=<value> to say what it is`,
          refuseDefault: true,
        });
        continue;
      }
      found.values.set(source, off);
      found.provenance.set(
        source,
        `read from stack ${stackName}: it has no ${key} and its ${beside} is empty, so ${key} starts off`,
      );
      continue;
    }
    const carried = read.value === null ? "" : (read.value.parameters[key] ?? "").trim();
    if (!pattern.test(carried)) {
      found.unread.push({
        source,
        why: `read from stack ${stackName}: ${key} is a value this parameter cannot take, so it was not used`,
        refuseDefault: true,
      });
      continue;
    }
    if (noModel) {
      found.values.set(source, "");
      found.provenance.set(source, LEGACY_MODEL_PARAMETER);
      continue;
    }
    found.values.set(source, carried === "" ? off : carried);
    found.provenance.set(
      source,
      read.value === null
        ? `read from CloudFormation: ${stackName} does not exist, so ${key} starts off`
        : `read from stack ${stackName}: this step keeps the ${key} it already has`,
    );
  }
}

/**
 * The regions the egress proxy admits. A hub that holds a list keeps it (the gate derives it); an empty or new one gets
 * every enabled region, home included, as the gate's region rule derives it, so the first run can read the account.
 */
async function resolveProxiedRegions(deps: ResolveDeps, found: Found): Promise<void> {
  const read = await tried(() => readExecutedStack(deps.aws, STACK_NAMES.hub));
  if (!read.ok) {
    found.unread.push({
      source: "proxiedRegions",
      why: `reading stack ${STACK_NAMES.hub}: ${read.why}, so nothing here can say what its ProxiedRegions is. Type --parameter ProxiedRegions=<value> to say what it is`,
      refuseDefault: true,
    });
    return;
  }
  const carried = (read.value?.parameters.ProxiedRegions ?? "").trim();
  if (carried !== "") {
    if (!PROXIED_REGIONS.test(carried)) {
      found.unread.push({
        source: "proxiedRegions",
        why: `read from stack ${STACK_NAMES.hub}: ProxiedRegions is a value this parameter cannot take, so it was not used`,
        refuseDefault: true,
      });
      return;
    }
    found.values.set("proxiedRegions", carried);
    found.provenance.set(
      "proxiedRegions",
      `read from stack ${STACK_NAMES.hub}: this step keeps the ProxiedRegions it already has`,
    );
    return;
  }
  const enabled = deps.enabledRegions === undefined ? null : await deps.enabledRegions().catch(() => null);
  if (enabled === null || !enabled.ok) {
    found.values.set("proxiedRegions", "");
    found.provenance.set(
      "proxiedRegions",
      `the account's enabled regions were not read${enabled === null ? "" : ` (${enabled.why})`}: empty, so the scanner reads ${deps.region} alone and reports every other region as a coverage gap until the install service sets it`,
    );
    return;
  }
  const regions = [...new Set([...enabled.regions, deps.region])].sort().join(",");
  found.values.set("proxiedRegions", regions);
  found.provenance.set(
    "proxiedRegions",
    "read from EC2: every region this account has enabled, as the install service derives it",
  );
}

const NODE_ROLE_ARN = /^arn:aws[a-z-]*:iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_/-]{1,512}$/;

/**
 * The node group's role: the one wardensec-base names, or none. The deploy role passes a borrowed role only as the base
 * names it, so a typed NodeRoleArn that is not the base's is refused before anything is planned.
 */
async function resolveNodeRole(deps: ResolveDeps, found: Found): Promise<void> {
  const source = "baseNodeRoleArn" as const;
  const typed = deps.typed?.NodeRoleArn;
  const read = await tried(() => readExecutedStack(deps.aws, STACK_NAMES.base));
  const base = read.ok && read.value !== null ? (read.value.parameters.NodeRoleArn ?? "").trim() : null;
  const name = "the nodeRoleArn answer before A02, which writes it into wardensec-base";
  if (base === null || (base !== "" && !NODE_ROLE_ARN.test(base))) {
    found.unread.push({
      source,
      why: `reading stack ${STACK_NAMES.base}: ${read.ok ? "it holds no NodeRoleArn this step can use" : read.why}, so nothing here can say which node role the deploy role may pass`,
      refuseDefault: true,
      refuseTyped: true,
    });
    return;
  }
  if (typed !== undefined && typed !== base) {
    found.unread.push({
      source,
      why:
        base === ""
          ? `wardensec-base names no node role, and the deploy role passes no other: to borrow ${typed}, set ${name}`
          : `wardensec-base names ${base}, and the deploy role passes no other node role: leave NodeRoleArn untyped, or set ${name}`,
      refuseTyped: true,
    });
    return;
  }
  found.values.set(source, base);
  found.provenance.set(
    source,
    base === ""
      ? `read from stack ${STACK_NAMES.base}: no borrowed node role, so this step creates wardensec-node`
      : `read from stack ${STACK_NAMES.base}: the node role A02 wrote from your nodeRoleArn answer`,
  );
}

async function deriveNotaryCode(
  deps: ResolveDeps,
  code: ReleaseCodePort,
  found: Found,
  wanted: ReadonlySet<ParameterSource>,
): Promise<void> {
  const verified = code.verified as Exclude<ReleaseCodePort["verified"], { unread: string }>;
  const refuse = (source: ParameterSource, key: string, why: string) =>
    found.unread.push({
      source,
      why:
        code.protectedStore && Object.hasOwn(CODE_ZIPS, source)
          ? why
          : `${why}. Submitting the empty default would leave the hub without the release's ${key}; type --parameter ${key}=<value> to say what it is`,
      refuseDefault: true,
      ...(code.protectedStore && Object.hasOwn(CODE_ZIPS, source) ? { refuseTyped: true } : {}),
    });
  const at = deps.release;
  const needsVersions = Object.keys(CODE_ZIPS).some((s) => wanted.has(s as ParameterSource));
  const versions = needsVersions ? await code.versions() : {};
  for (const [source, key, pattern] of NOTARY_SOURCES) {
    if (!wanted.has(source)) continue;
    const set = (value: string, where: string) => {
      if (!pattern.test(value)) {
        refuse(source, key, `${where} is a value ${key} cannot take`);
        return;
      }
      found.values.set(source, value);
      found.provenance.set(source, where);
    };
    if (source === "notaryReleaseBucket" || source === "notaryRelease") {
      if (at === undefined || "unread" in at) {
        refuse(source, key, at === undefined ? "nothing on this run read the release bucket" : at.unread);
      } else if (source === "notaryReleaseBucket") {
        set(at.bucket, "read from the base stack: its ReleaseBucketName output, where A03 loaded this release");
      } else {
        set(at.release, "the release the launcher verified and this run carries");
      }
    } else if (source === "notaryReleaseSha256") {
      set(verified.releaseSha256, "the SHA-256 of the release.txt the launcher verified");
    } else if (source === "notaryKernelSha256") {
      if (verified.kernelSha256 === null) refuse(source, key, "the verified release lists no authority-kernel.js");
      else set(verified.kernelSha256, "the verified release's authority-kernel.js line");
    } else {
      const zip = CODE_ZIPS[source] as string;
      if ("unread" in versions) {
        refuse(source, key, versions.unread as string);
        continue;
      }
      const v = (versions as Readonly<Record<string, string>>)[zip];
      set(
        v ?? "",
        v === undefined
          ? `the verified release ships no ${zip}, so the hub runs without it`
          : code.protectedStore
            ? `the version of ${zip} verified at its signed content address in the protected deployment bucket`
            : `the S3 object version A03 recorded for releases/<release>/${zip}, whose hash is the verified release's line`,
      );
    }
  }
}

async function resolveNotaryCode(deps: ResolveDeps, found: Found, wanted: ReadonlySet<ParameterSource>): Promise<void> {
  if (deps.code !== undefined) {
    if ("unread" in deps.code.verified) {
      for (const [source] of NOTARY_SOURCES) {
        if (wanted.has(source))
          found.unread.push({
            source,
            why: deps.code.verified.unread,
            refuseDefault: true,
            refuseTyped: true,
          });
      }
    } else {
      await deriveNotaryCode(deps, deps.code, found, wanted);
    }
    return;
  }
  const stackName = STACK_NAMES.hub;
  const sources = NOTARY_SOURCES.filter(([source]) => wanted.has(source));
  const read = await tried(() => readExecutedStack(deps.aws, stackName));
  if (!read.ok) {
    for (const [source, key] of sources) {
      found.unread.push({
        source,
        why: `reading stack ${stackName}: ${read.why}, so nothing here can say whether it runs a ledger writer. Submitting the empty default would delete one that exists; type --parameter ${key}=<value> to say what it is`,
        refuseDefault: true,
      });
    }
    return;
  }
  for (const [source, key, pattern] of sources) {
    const carried = read.value === null ? "" : (read.value.parameters[key] ?? "").trim();
    if (!pattern.test(carried)) {
      found.unread.push({
        source,
        why: `read from stack ${stackName}: ${key} is a value this parameter cannot take, so it was not used`,
        refuseDefault: true,
      });
      continue;
    }
    found.values.set(source, carried);
    found.provenance.set(
      source,
      read.value === null
        ? `read from CloudFormation: ${stackName} does not exist, so this is a first install and it has no ledger writer until a release names its code`
        : carried === ""
          ? `read from stack ${stackName}: it runs no ledger writer, and this step keeps it that way`
          : `read from stack ${stackName}: this step keeps the ledger writer's ${key} the stack already has`,
    );
  }
}

// THE SETUP CODE'S COMMITMENT (flow G step 1; src/setup/genesis.ts holds the rules).
function settle(found: Found, source: "genesisCommitment" | "genesisReissue", d: CommitmentDecision): void {
  if (d.kind === "keep") {
    found.values.set(source, d.value);
    found.provenance.set(source, d.why);
    return;
  }
  if (d.kind === "typed") {
    found.provenance.set(source, d.why);
    return;
  }
  found.unread.push({
    source,
    why: d.why,
    refuseDefault: true,
    ...(d.evenTyped ? { refuseTyped: true as const } : {}),
  });
}

interface HubFacts {
  carried: string | null | "unread";
  installId: string | null;
  generation: string | null;
}

async function readHubFacts(deps: ResolveDeps): Promise<HubFacts> {
  const read = await tried(() => readExecutedStack(deps.aws, STACK_NAMES.hub));
  if (!read.ok) return { carried: "unread", installId: null, generation: null };
  if (read.value === null) return { carried: null, installId: null, generation: null };
  const p = read.value.parameters;
  const raw = (p[GENESIS_PARAMETER] ?? "").trim();
  return {
    carried: raw === "" ? null : raw,
    installId: p.InstallId ?? null,
    generation: p.AuthorityGeneration ?? "01",
  };
}

async function resolveGenesisCommitment(deps: ResolveDeps, found: Found): Promise<void> {
  const hub = await readHubFacts(deps);
  settle(
    found,
    "genesisCommitment",
    a09Commitment({ carried: hub.carried, typed: deps.typed?.[GENESIS_PARAMETER], drawn: deps.drawn }),
  );
}

async function resolveGenesisReissue(deps: ResolveDeps, found: Found): Promise<void> {
  const hub = await readHubFacts(deps);
  let positionZero: PositionZero | null = null;
  if (hub.installId !== null && hub.generation !== null && deps.positionZero !== undefined) {
    positionZero = await deps
      .positionZero(authorityBucketName(deps.account, hub.installId, hub.generation))
      .catch(() => ({ unread: "reading the ledger bucket failed" }));
  }
  settle(
    found,
    "genesisReissue",
    a09bCommitment({ carried: hub.carried, typed: deps.typed?.[GENESIS_PARAMETER], positionZero }),
  );
}

// A new generation (rules in src/setup/recover.ts): exactly one past the hub's, and only from a generation whose bucket
// holds position 0, which also stops a second run from moving on again.
async function resolveNewGeneration(
  deps: ResolveDeps,
  found: Found,
  wanted: ReadonlySet<ParameterSource>,
): Promise<void> {
  const hub = await readHubFacts(deps);
  if (wanted.has("authorityGenerationNext")) {
    let positionZero: PositionZero | null = null;
    if (hub.installId !== null && hub.generation !== null && deps.positionZero !== undefined) {
      positionZero = await deps
        .positionZero(authorityBucketName(deps.account, hub.installId, hub.generation))
        .catch(() => ({ unread: "reading the ledger bucket failed" }));
    }
    const carried = hub.carried === "unread" ? "unread" : hub.generation;
    const d = newGenerationDecision({ carried, typed: deps.typed?.AuthorityGeneration, positionZero });
    if (d.kind === "next") {
      found.values.set("authorityGenerationNext", d.value);
      found.provenance.set("authorityGenerationNext", d.why);
    } else {
      found.unread.push({ source: "authorityGenerationNext", why: d.why, refuseDefault: true, refuseTyped: true });
    }
  }
  if (wanted.has("genesisNewGeneration")) {
    const d = newGenerationCommitment({ carried: hub.carried, typed: deps.typed?.[GENESIS_PARAMETER] });
    if (d.kind === "typed") found.provenance.set("genesisNewGeneration", d.why);
    else {
      found.unread.push({
        source: "genesisNewGeneration",
        why: d.why,
        refuseDefault: true,
        ...(deps.typed?.[GENESIS_PARAMETER] === undefined ? {} : { refuseTyped: true as const }),
      });
    }
  }
}

// ACTS A08 AND A09'S READS. A read that failed (a denial, a timeout) refuses the default only: the operator may type
// what they know.
async function resolveAddress(
  deps: ResolveDeps,
  found: Found,
  wanted: ReadonlySet<ParameterSource>,
  addressWanted: readonly ParameterSource[],
): Promise<void> {
  const { answers } = deps;
  const refuseAll = (sources: readonly ParameterSource[], why: string, refused: boolean): void => {
    for (const source of sources) {
      if (found.values.has(source)) continue;
      found.unread.push({ source, why, refuseDefault: true, ...(refused ? { refuseTyped: true as const } : {}) });
    }
  };
  if (deps.address === undefined) {
    refuseAll(addressWanted, "nothing on this run could read your address and cluster network", false);
    return;
  }
  const ecs = deps.hosting === "ecs";
  const network = ecs ? `Warden's own network, stack ${STACK_NAMES.runtime}` : `cluster ${answers.cluster}`;
  const facts = await deps.address.facts({
    zone: answers.zone,
    whereDnsLives: answers.whereDnsLives,
    cluster: answers.cluster,
    ...(ecs ? { hosting: "ecs" as const } : {}),
  });
  if (!facts.ok) {
    refuseAll(addressWanted, `A08 read your name, its DNS and ${network}: ${facts.why}`, facts.refused);
    return;
  }
  const f = facts.value;
  const where = `read with your session from your domain's DNS and ${network}`;
  // Each read stands alone: a failed one leaves its own values unread, with the call that failed, and the rest are taken.
  const failed = f.failed ?? {};
  const groupSources: Record<FactGroup, readonly ParameterSource[]> = {
    zone: ["addressExistingZoneId", "addressZoneId", "addressZoneNameServers"],
    network: [
      "addressVpcId",
      "addressClusterSecurityGroupId",
      "addressEdgeSubnetCidrs",
      "addressEdgeAvailabilityZones",
      "addressInternetGatewayId",
    ],
    controller: ["addressControllerRoleArn", "addressControllerServiceAccount"],
    pager: ["addressPagerTopicArn"],
  };
  for (const g of Object.keys(groupSources) as FactGroup[]) {
    const why = failed[g];
    if (why === undefined) continue;
    // Where the domain is served elsewhere the zone is the address stack's own, read from its outputs below, and the
    // zone read (is the name free at your provider) bears on ExistingZoneId alone.
    const sources =
      g === "zone" && answers.whereDnsLives === "elsewhere" ? (["addressExistingZoneId"] as const) : groupSources[g];
    refuseAll(
      sources.filter((source) => wanted.has(source)),
      `A08 could not read ${why}`,
      false,
    );
  }
  const take = (source: ParameterSource, value: string, ok: (v: string) => boolean) => {
    if (wanted.has(source) && !found.unread.some((u) => u.source === source)) found.keep(source, value, ok, where);
  };
  take("addressVpcId", f.VpcId, (v) => VPC_ID.test(v));
  take("addressClusterSecurityGroupId", f.ClusterSecurityGroupId, (v) => SG_ID.test(v));
  take("addressEdgeSubnetCidrs", f.EdgeSubnetCidrs, LIST_OF(CIDR));
  take("addressEdgeAvailabilityZones", f.EdgeAvailabilityZones, LIST_OF(/^[a-z0-9-]{3,32}$/));
  take("addressInternetGatewayId", f.InternetGatewayId, (v) => IGW_ID.test(v));
  if (ecs) {
    // No cluster, so no load balancer controller to keep off the edge's listener: the edge takes both empty.
    for (const source of ["addressControllerRoleArn", "addressControllerServiceAccount"] as const) {
      if (!wanted.has(source)) continue;
      found.values.set(source, "");
      found.provenance.set(source, "empty: on ECS there is no cluster, so no load balancer controller exists");
    }
  } else {
    take("addressControllerRoleArn", f.ControllerRoleArn, (v) => ROLE_ARN.test(v));
    take("addressControllerServiceAccount", f.ControllerServiceAccount, (v) => SERVICE_ACCOUNT.test(v));
  }
  // The two values whose empty string is a legal answer and means something, set directly because keep() calls empty a
  // failure: no hub topic yet (alerts go to the edge stack's own topic), and no existing zone (A08 creates one).
  if (wanted.has("addressPagerTopicArn") && failed.pager === undefined && TOPIC_ARN.test(f.PagerTopicArn)) {
    found.values.set("addressPagerTopicArn", f.PagerTopicArn);
    found.provenance.set(
      "addressPagerTopicArn",
      f.PagerTopicArn === ""
        ? `${where}: no hub topic exists yet, so alerts go to the console endpoint stack's own topic and your alert address`
        : where,
    );
  }
  // Route 53 names the nearest serving zone. A09 checks delegation when this machine cannot read public DNS.
  const zoneUnchecked =
    f.dnsUnread === null
      ? ""
      : `; public DNS could not be read here (${f.dnsUnread}), so whether it asks this zone is checked at A09`;
  if (
    wanted.has("addressExistingZoneId") &&
    failed.zone === undefined &&
    /^(|Z[A-Z0-9]{1,32})$/.test(f.ExistingZoneId)
  ) {
    found.values.set("addressExistingZoneId", f.ExistingZoneId);
    found.provenance.set(
      "addressExistingZoneId",
      (f.ExistingZoneId === ""
        ? `${where}: the domain is served elsewhere, so this step creates the zone`
        : `${where}: Route 53 zone ${f.zoneName ?? answers.zone} (${f.ExistingZoneId}) in this account serves ${answers.zone}${zoneUnchecked}`) +
        (f.owned?.length ? `; ${f.owned.join(", ")} already this install's` : ""),
    );
  }

  const zoneWanted = wants(wanted, ["addressZoneId", "addressZoneNameServers"]);
  if (zoneWanted.length === 0) return;
  if (failed.zone !== undefined && answers.whereDnsLives === "route53-here") return;
  let zoneId = f.ExistingZoneId;
  let zoneWhere = `${where}: Route 53 already serves ${answers.zone} in this account`;
  if (answers.whereDnsLives === "elsewhere") {
    const name = STACK_NAMES.address;
    const read = await tried(() => readExecutedStack(deps.aws, name));
    if (!read.ok) {
      found.missed(zoneWanted, `reading stack ${name}: ${read.why}`);
      return;
    }
    if (read.value === null) {
      found.missed(zoneWanted, `stack ${name} does not exist yet, so there is no zone to read`);
      return;
    }
    zoneId = (read.value.outputs.ZoneId ?? "").trim();
    zoneWhere = `read from stack ${name}, output ZoneId`;
  }
  if (!/^Z[A-Z0-9]{1,32}$/.test(zoneId)) {
    found.missed(zoneWanted, `${zoneWhere} returned no zone id this parameter can take`);
    return;
  }
  // A09's read: public DNS delegates the name to this zone. Until it does, the certificate the edge asks for cannot
  // validate and the edge would wait out its timeout and roll back, so the values the edge needs stay unread.
  const delegation = await deps.address.delegation({
    zone: answers.zone,
    whereDnsLives: answers.whereDnsLives,
    zoneId,
  });
  if (!delegation.ok) {
    refuseAll(zoneWanted, `A09, the delegation: ${delegation.why}`, delegation.refused);
    return;
  }
  if (wanted.has("addressZoneId")) found.keep("addressZoneId", zoneId, (v) => /^Z[A-Z0-9]{1,32}$/.test(v), zoneWhere);
  if (wanted.has("addressZoneNameServers")) {
    found.keep(
      "addressZoneNameServers",
      delegation.value.nameServers.join(","),
      LIST_OF(HOSTNAME),
      `read from Route 53 zone ${zoneId}, and public DNS delegates ${answers.zone} to exactly these`,
    );
  }
}

// THE SIGNING ADDRESS DOES NOT MOVE BY ACCIDENT.
async function guardSigningHostname(deps: ResolveDeps, found: Found): Promise<void> {
  const next = found.values.get("signingHostname");
  if (next === undefined) return;
  if (deps.typed?.SigningHostnameChange === SIGNING_HOSTNAME_CHANGE_PHRASE) return;
  const name = STACK_NAMES.edge;
  const read = await tried(() => readExecutedStack(deps.aws, name));
  const type = `To do it anyway, type --parameter SigningHostnameChange=${SIGNING_HOSTNAME_CHANGE_PHRASE}`;
  let why: string;
  if (!read.ok) {
    why = `stack ${name} could not be read (${read.code ?? "no AWS error code"}), so setup cannot tell whether your answers move the signing address from ${next}. Moving it stops every recorded decision applying for good. Run setup again when the read succeeds. ${type}`;
  } else {
    if (read.value === null) return;
    const previous = (read.value.parameters.SigningHostname ?? "").trim();
    if (previous === "" || previous === next) return;
    why = `stack ${name} signs at ${previous.slice(0, 128)}, and your answers would move it to ${next}. Every recorded decision is signed for the old address and would stop applying for good. ${type}`;
  }
  found.values.delete("signingHostname");
  found.provenance.delete("signingHostname");
  found.unread.push({ source: "signingHostname", why, refuseDefault: true, refuseTyped: true });
}

const guardedDeps = new WeakSet<ResolveDeps>();

/** Wraps this resolution's named boundary reads (address, callbacks, Defend) with the approved guard, in place. */
function guardApprovedCallbacks(deps: ResolveDeps): void {
  const guard = deps.approvedGuard;
  if (guard === undefined || guardedDeps.has(deps)) return;
  guardedDeps.add(deps);
  const assert = (op: string): void => guard.assert(op);
  if (deps.address) {
    const address = deps.address;
    deps.address = {
      facts: (q) => {
        assert("address:facts");
        return address.facts(q);
      },
      delegation: (q) => {
        assert("address:delegation");
        return address.delegation(q);
      },
    };
  }
  if (deps.positionZero) {
    const inner = deps.positionZero;
    deps.positionZero = (bucket) => {
      assert("callback:positionZero");
      return inner(bucket);
    };
  }
  if (deps.instanceTags) {
    const inner = deps.instanceTags;
    deps.instanceTags = (ids) => {
      assert("callback:instanceTags");
      return inner(ids);
    };
  }
  if (deps.wardenGroups) {
    const inner = deps.wardenGroups;
    deps.wardenGroups = () => {
      assert("callback:wardenGroups");
      return inner();
    };
  }
  if (deps.ebsDefaultKey) {
    const inner = deps.ebsDefaultKey;
    deps.ebsDefaultKey = () => {
      assert("callback:ebsDefaultKey");
      return inner();
    };
  }
  if (deps.enabledRegions) {
    const inner = deps.enabledRegions;
    deps.enabledRegions = () => {
      assert("callback:enabledRegions");
      return inner();
    };
  }
  if (deps.servedVersions) {
    const inner = deps.servedVersions;
    deps.servedVersions = () => {
      assert("callback:servedVersions");
      return inner();
    };
  }
  if (deps.globalWatcherZones) {
    const inner = deps.globalWatcherZones;
    deps.globalWatcherZones = () => {
      assert("callback:globalWatcherZones");
      return inner();
    };
  }
  if (deps.code) {
    const inner = deps.code;
    deps.code = {
      ...inner,
      versions: () => {
        assert("callback:releaseVersions");
        return inner.versions();
      },
    };
  }
  if (deps.defend) {
    const inner = deps.defend;
    deps.defend = {
      ...inner,
      verifierSha256: () => {
        assert("defend:verifierSha256");
        return inner.verifierSha256();
      },
      genesisSha256: (bucket) => {
        assert("defend:genesisSha256");
        return inner.genesisSha256(bucket);
      },
      ...(inner.signedVerifier
        ? {
            signedVerifier: (at: Parameters<NonNullable<typeof inner.signedVerifier>>[0]) => {
              assert("defend:signedVerifier");
              return inner.signedVerifier?.(at) as ReturnType<NonNullable<typeof inner.signedVerifier>>;
            },
          }
        : {}),
      ...(inner.signerSha256
        ? {
            signerSha256: () => {
              assert("defend:signerSha256");
              return inner.signerSha256?.() as ReturnType<NonNullable<typeof inner.signerSha256>>;
            },
          }
        : {}),
    };
  }
}

export async function resolveSources(given: ResolveDeps, wanted: ReadonlySet<ParameterSource>): Promise<Resolution> {
  const deps = given;
  if (deps.approvedGuard) {
    deps.approvedGuard.phase.site = "resolveHosting";
    guardApprovedCallbacks(deps);
  }
  const hosted = new Found();
  await resolveHosting(deps, hosted, wanted);
  const handled = new Set<ParameterSource>([...HOSTING_SOURCES, ...(deps.hosting === "ecs" ? ECS_HANDLED : [])]);
  if (deps.hosting === "ecs") await resolveOnEcs(deps, hosted, wanted);
  const rest = await resolveEstate(deps, new Set([...wanted].filter((source) => !handled.has(source))));
  return {
    values: new Map([...rest.values, ...hosted.values]),
    provenance: new Map([...rest.provenance, ...hosted.provenance]),
    unread: [...rest.unread, ...hosted.unread],
  };
}

// ---- hosting ----------------------------------------------------------------------------------------------------

/** The sources that say where Warden runs, resolved on either hosting. */
const HOSTING_SOURCES: readonly ParameterSource[] = [
  "hosting",
  "consoleClusterName",
  "baseOwnVpcId",
  "consoleTargetNaming",
  "ecsZoneA",
  "ecsZoneB",
  "s3PrefixListId",
  "ecsChecksSubnetId",
  "ecsEndpointSecurityGroupId",
];

/** The ECS cluster the ECS stack makes; the console endpoint carries its name where EKS carries the answered one. */
export const ECS_CLUSTER_NAME = "wardensec";

/** On ECS these come from stack wardensec-ecs, or are empty because no cluster exists; EKS never reads them so. */
const ECS_FROM_STACK: readonly ParameterSource[] = [
  "ecsChecksSubnetId",
  "ecsEndpointSecurityGroupId",
  "clusterVpcId",
  "clusterEndpointSubnetIds",
  "vpcRouteTableIds",
  "vpcEndpointIngressCidr",
  "vpcNatEgressCidrs",
  "vpcS3EndpointId",
  "wardensecSourceAddressPrefix",
  keptSource("hub", "ReuseEndpointIds"),
];
const ECS_EMPTY: readonly ParameterSource[] = [
  "clusterOidcIssuerHost",
  "clusterOidcProviderArn",
  "clusterAuditLogGroup",
];
/** The cluster act's own reads, which no ECS act submits: refused, never guessed, if one is ever asked for. */
const ECS_NO_CLUSTER: readonly ParameterSource[] = [
  "clusterSecurityGroupId",
  "clusterPrivateSubnetIds",
  "clusterPodIdentityAddon",
  "clusterExistingOidcProviderArn",
  "baseNodeRoleArn",
  "clusterDefendEnabled",
  "clusterVerifierSecurityGroupId",
];
const ECS_HANDLED: readonly ParameterSource[] = [...ECS_FROM_STACK, ...ECS_EMPTY, ...ECS_NO_CLUSTER];

export const ZONE_ID = /^[a-z0-9]+-az[1-9][0-9]*$/;
const PREFIX_LIST = /^pl-[0-9a-f]{8,17}$/;
const SubnetZones = z.object({
  Subnets: z.array(z.object({ AvailabilityZoneId: z.string().optional(), State: z.string().optional() })).optional(),
});

export async function readSubnetZones(aws: AwsCaller, requireAvailable = false): Promise<string[]> {
  const read = await callAllListed(aws, "ec2", "DescribeSubnets", {}, SubnetZones, "Subnets");
  return [
    ...new Set(
      (read.Subnets ?? []).flatMap(({ AvailabilityZoneId: id, State: state }) =>
        id && ZONE_ID.test(id) && (!requireAvailable || state === "available") ? [id] : [],
      ),
    ),
  ].sort((a, b) => Number(a.split("-az")[1]) - Number(b.split("-az")[1]) || (a < b ? -1 : a > b ? 1 : 0));
}

async function resolveHosting(deps: ResolveDeps, found: Found, wanted: ReadonlySet<ParameterSource>): Promise<void> {
  const ecs = deps.hosting === "ecs";
  if (!ecs) {
    for (const source of wants(wanted, ["ecsChecksSubnetId", "ecsEndpointSecurityGroupId"])) {
      found.values.set(source, "");
      found.provenance.set(source, "empty on EKS");
    }
  }
  if (wanted.has("hosting")) {
    found.keep(
      "hosting",
      ecs ? "ecs" : "eks",
      (v) => v === "eks" || v === "ecs",
      ecs ? "Warden runs on Fargate in its own VPC" : "your saved EKS hosting selection",
    );
  }
  if (wanted.has("consoleTargetNaming")) {
    const live = await tried(() => readExecutedStack(deps.aws, STACK_NAMES.edge));
    if (!live.ok)
      found.unread.push({
        source: "consoleTargetNaming",
        why: "the installed console target group naming mode could not be read",
        refuseTyped: true,
        refuseDefault: true,
      });
    else {
      const mode =
        live.value === null ? (ecs ? "legacy" : "install") : (live.value.parameters.ConsoleTargetNaming ?? "legacy");
      found.keep(
        "consoleTargetNaming",
        mode,
        (v) => v === "install" || v === "legacy",
        "the existing edge keeps its physical target group; a new embedded edge uses the install ID",
      );
    }
  }
  if (wanted.has("consoleClusterName")) {
    found.keep(
      "consoleClusterName",
      ecs ? ECS_CLUSTER_NAME : deps.answers.cluster,
      (v) => /^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/.test(v),
      ecs
        ? `the ECS cluster ${ECS_CLUSTER_NAME} that wardensec-ecs makes`
        : `your answer cluster (${deps.answers.cluster})`,
    );
  }
  if (wanted.has("s3PrefixListId")) {
    const read = await tried(() => readExecutedStack(deps.aws, STACK_NAMES.gate));
    const where = `read from stack ${STACK_NAMES.gate}: the S3 prefix list A02 read into the install service`;
    if (!read.ok)
      found.unread.push({ source: "s3PrefixListId", why: `reading stack ${STACK_NAMES.gate}: ${read.why}` });
    else if (read.value === null)
      found.unread.push({
        source: "s3PrefixListId",
        why: `stack ${STACK_NAMES.gate} does not exist yet: run A02 first`,
      });
    else found.keep("s3PrefixListId", read.value.parameters.S3PrefixListId, (v) => PREFIX_LIST.test(v), where);
  }
  if (wanted.has("baseOwnVpcId")) {
    const read = await tried(() => readExecutedStack(deps.aws, STACK_NAMES.base));
    const id = read.ok ? read.value?.outputs.OwnVpcId : undefined;
    if (
      id === undefined ||
      !/^vpc-[0-9a-f]{8,17}$/.test(id) ||
      (deps.typed?.Vpc !== undefined && deps.typed.Vpc !== id)
    ) {
      found.unread.push({
        source: "baseOwnVpcId",
        why: "The administrator base must identify this install's VPC.",
        refuseDefault: true,
        refuseTyped: true,
      });
    } else {
      found.keep("baseOwnVpcId", id, (v) => v === id, "OwnVpcId from the administrator base");
    }
  }
  const zones = wants(wanted, ["ecsZoneA", "ecsZoneB"]);
  if (zones.length > 0) await resolveEcsZones(deps, found, zones);
}

// A subnet cannot move zone, so a stack that holds two keeps them. A first install takes the first two zone ids, in
// order, that hold a subnet in this region: a zone the account has never used could be one an older account cannot
// launch Fargate in, and setup holds no ec2:DescribeAvailabilityZones to tell.
async function resolveEcsZones(deps: ResolveDeps, found: Found, zones: readonly ParameterSource[]): Promise<void> {
  const held = await tried(() => readExecutedStack(deps.aws, STACK_NAMES.runtime));
  if (!held.ok) {
    found.missed(zones, `reading stack ${STACK_NAMES.runtime}: ${held.why}`);
    return;
  }
  if (held.value !== null) {
    const where = `read from stack ${STACK_NAMES.runtime}: a subnet cannot move zone, so this step keeps the zones it has`;
    if (zones.includes("ecsZoneA")) found.keep("ecsZoneA", held.value.parameters.ZoneA, (v) => ZONE_ID.test(v), where);
    if (zones.includes("ecsZoneB")) found.keep("ecsZoneB", held.value.parameters.ZoneB, (v) => ZONE_ID.test(v), where);
    return;
  }
  if (deps.approvedEcsZones !== undefined) {
    const where = "the approved availability zone";
    if (zones.includes("ecsZoneA")) found.keep("ecsZoneA", deps.approvedEcsZones[0], (v) => ZONE_ID.test(v), where);
    if (zones.includes("ecsZoneB")) found.keep("ecsZoneB", deps.approvedEcsZones[1], (v) => ZONE_ID.test(v), where);
    return;
  }
  const typed = "Type --parameter ZoneA=<zone id> --parameter ZoneB=<another zone id>, like use1-az1 and use1-az2";
  const read = await tried(() => readSubnetZones(deps.aws));
  if (!read.ok) {
    found.missed(zones, `reading this region's subnets for their zones: ${read.why}. ${typed}`);
    return;
  }
  const ids = read.value;
  if (ids.length < 2) {
    found.missed(
      zones,
      `this region holds subnets in ${ids.length === 0 ? "no zone" : "one zone"}, and the ECS network needs two. ${typed}`,
    );
    return;
  }
  const where = `read from this region's subnets: the first two zones that hold one (${ids.slice(0, 2).join(", ")})`;
  if (zones.includes("ecsZoneA")) found.keep("ecsZoneA", ids[0], (v) => ZONE_ID.test(v), where);
  if (zones.includes("ecsZoneB")) found.keep("ecsZoneB", ids[1], (v) => ZONE_ID.test(v), where);
}

// The hub and the console endpoint on ECS read Warden's own network from the stack A05e made. The hub reuses that
// stack's endpoints, the S3 gateway among them, so its off-estate deny admits exactly them, and creates none of its own:
// EC2 refuses a second private-DNS endpoint for one service in one VPC.
async function resolveOnEcs(deps: ResolveDeps, found: Found, wanted: ReadonlySet<ParameterSource>): Promise<void> {
  for (const source of wants(wanted, ECS_EMPTY)) {
    found.values.set(source, "");
    found.provenance.set(source, "empty: on ECS Warden runs in no Kubernetes cluster, so there is no cluster to name");
  }
  for (const source of wants(wanted, ECS_NO_CLUSTER)) {
    found.unread.push({
      source,
      why: "on ECS Warden runs in no Kubernetes cluster, so this cluster value has nothing to be read from",
      refuseDefault: true,
      refuseTyped: true,
    });
  }
  const fromStack = wants(wanted, ECS_FROM_STACK);
  if (fromStack.length === 0) return;
  const enforceOwnVpc = wanted.has(SHARED_REUSE);
  const rejectNetwork = (why: string) =>
    found.unread.unshift({
      source: SHARED_REUSE,
      why,
      code: raiseSetupRefusal(SHARED_ENDPOINTS, "PREFLIGHT"),
      refuseDefault: true,
      refuseTyped: true,
    });
  const name = STACK_NAMES.runtime;
  const read = await tried(() => readExecutedStack(deps.aws, name));
  if (!read.ok) {
    found.missed(fromStack, `reading stack ${name}: ${read.why}`);
    if (enforceOwnVpc) rejectNetwork("The dedicated network could not be read.");
    return;
  }
  if (read.value === null) {
    if (enforceOwnVpc) rejectNetwork("The dedicated network has not been created. Complete the network step first.");
    found.missed(
      fromStack,
      `stack ${name} does not exist yet: A05e builds Warden's ECS network, and this step reads it`,
    );
    return;
  }
  const out = read.value.outputs;
  const where = (key: string) => `read from stack ${name}, output ${key}`;
  const vpcId = (out.VpcId ?? "").trim();
  const endpointIds = (out.InterfaceEndpointIds ?? "")
    .split(",")
    .map((id) => id.trim())
    .join(",");
  if (enforceOwnVpc) {
    const matches = {
      Hosting: "ecs",
      VpcId: vpcId,
      ReuseEndpointIds: endpointIds,
      ReuseS3EndpointId: out.S3EndpointId,
      EcsChecksSubnetId: out.ProxySubnetId,
      EcsEndpointSecurityGroupId: out.EndpointSecurityGroupId,
    };
    if (
      !VPC_ID.test(vpcId) ||
      !LIST_OF(VPCE_ID)(endpointIds) ||
      !VPCE_ID.test(out.S3EndpointId ?? "") ||
      (wanted.has("ecsChecksSubnetId") && !SUBNET_ID.test(out.ProxySubnetId ?? "")) ||
      (wanted.has("ecsEndpointSecurityGroupId") && !SG_ID.test(out.EndpointSecurityGroupId ?? "")) ||
      Object.entries(matches).some(([key, value]) => deps.typed?.[key] !== undefined && deps.typed[key] !== value)
    ) {
      rejectNetwork(
        "The hub requires the VPC and endpoints of Warden's dedicated network. Check the network stack and remove overrides.",
      );
      return;
    }
  }
  if (wanted.has("clusterVpcId")) found.keep("clusterVpcId", vpcId, (v) => VPC_ID.test(v), where("VpcId"));
  if (wanted.has("ecsChecksSubnetId"))
    found.keep("ecsChecksSubnetId", out.ProxySubnetId, (v) => SUBNET_ID.test(v), where("ProxySubnetId"));
  if (wanted.has("ecsEndpointSecurityGroupId"))
    found.keep(
      "ecsEndpointSecurityGroupId",
      out.EndpointSecurityGroupId,
      (v) => SG_ID.test(v),
      where("EndpointSecurityGroupId"),
    );
  if (wanted.has("clusterEndpointSubnetIds"))
    found.keep("clusterEndpointSubnetIds", out.AppSubnetIds, LIST_OF(SUBNET_ID), where("AppSubnetIds"));
  if (wanted.has("vpcNatEgressCidrs"))
    found.keep("vpcNatEgressCidrs", out.NatEgressCidrs, LIST_OF(CIDR), where("NatEgressCidrs"));
  if (wanted.has("vpcS3EndpointId"))
    found.keep("vpcS3EndpointId", out.S3EndpointId, (v) => VPCE_ID.test(v), where("S3EndpointId"));
  if (wanted.has("vpcRouteTableIds")) {
    // The hub creates no S3 gateway endpoint of its own on ECS: the ECS stack's carries the task route tables.
    found.values.set("vpcRouteTableIds", "");
    found.provenance.set("vpcRouteTableIds", `empty: the S3 gateway endpoint on ${name}'s route tables is reused`);
  }
  const reuse = keptSource("hub", "ReuseEndpointIds");
  if (wanted.has(reuse)) {
    found.keep(
      reuse,
      endpointIds,
      LIST_OF(VPCE_ID),
      `read from stack ${name}, output InterfaceEndpointIds: the hub reuses Warden's own endpoints and makes none`,
    );
  }
  if (wanted.has("vpcEndpointIngressCidr") || wanted.has("wardensecSourceAddressPrefix")) {
    const cidrs = await tried(() => vpcCidrs(deps.aws, vpcId));
    const at = `read from VPC ${vpcId}, which ${name} made for Warden alone`;
    if (!cidrs.ok || !VPC_ID.test(vpcId)) {
      found.missed(
        wants(wanted, ["vpcEndpointIngressCidr", "wardensecSourceAddressPrefix"]),
        `${at}: ${cidrs.ok ? "the stack reported no VPC" : cidrs.why}`,
      );
      return;
    }
    if (wanted.has("vpcEndpointIngressCidr"))
      found.keep("vpcEndpointIngressCidr", cidrs.value.join(","), (v) => ENDPOINT_INGRESS_CIDRS.test(v), at);
    if (wanted.has("wardensecSourceAddressPrefix")) {
      found.keep(
        "wardensecSourceAddressPrefix",
        sourcePrefixOf(cidrs.value) ?? "",
        (v) => SOURCE_PREFIX.test(v),
        `${at}: every address in it is one of Warden's tasks`,
      );
    }
  }
}

async function resolveEstate(given: ResolveDeps, wanted: ReadonlySet<ParameterSource>): Promise<Resolution> {
  if (given.approvedGuard) given.approvedGuard.phase.site = "resolveEstate";
  const found = new Found();
  if (wanted.has("globalWatcherZones")) await resolveWatcherZones(given, found);
  const deps = await resolveKept(given, found, wanted);
  const { answers } = deps;

  // Computed, not read.
  if (wanted.has("consoleHostname")) {
    found.keep(
      "consoleHostname",
      consoleHostnameFor(answers.zone),
      (v) => HOSTNAME.test(v),
      "built from your answer zone: console.<zone>",
    );
  }
  if (wanted.has("signingHostname")) {
    found.keep(
      "signingHostname",
      signingHostnameFor(answers.zone),
      (v) => HOSTNAME.test(v),
      "built from your answer zone: sign.<zone>",
    );
  }

  // The hub creates the console's role, its Pod Identity association and its bucket statements only when it is told the
  // console exists, and it defaults to off so that an unattended update never deletes a Cloudflare install's secret.
  if (wanted.has("consoleEnabled")) {
    found.keep(
      "consoleEnabled",
      consoleProviderOf(answers) === "alb-cognito" ? "true" : "false",
      (v) => v === "true" || v === "false",
      answers.consoleProvider === undefined
        ? "the default: the console endpoint is alb-cognito"
        : `your --expert choice "consoleProvider" (${answers.consoleProvider})`,
    );
  }

  if (wanted.has("noticeEmail")) {
    const notice = noticeEmailOf(answers);
    if (notice === "") {
      found.values.set("noticeEmail", "");
      found.provenance.set(
        "noticeEmail",
        answers.noticeEmail === undefined
          ? 'empty: notices reach your e-mail ("firstOperatorEmail") as the owner address'
          : 'empty: your --expert choice "noticeEmail" is the owner address, which already receives every notice',
      );
    } else {
      found.keep("noticeEmail", notice, (v) => NOTICE_EMAIL.test(v), 'your --expert choice "noticeEmail"');
    }
  }

  // The pager address and the node group, defaulted (section 3): your e-mail, and wardensec.
  if (wanted.has("alertEmail")) {
    found.keep(
      "alertEmail",
      alertEmailOf(answers),
      (v) => NOTICE_EMAIL.test(v),
      answers.alertEmail === undefined
        ? 'your e-mail ("firstOperatorEmail"). Pager reaches nobody until an address is confirmed.'
        : 'your --expert choice "alertEmail"',
    );
  }
  if (wanted.has("nodeGroupName")) {
    found.keep(
      "nodeGroupName",
      nodeGroupOf(answers),
      (v) => NODE_GROUP.test(v),
      answers.nodeGroupName === undefined
        ? "the default node group name; Install › Placement changes it"
        : 'your --expert choice "nodeGroupName"',
    );
  }

  // The release this run carries (not an answer): the bucket the base stack made and the release the launcher verified.
  for (const source of ["releaseBucket", "release"] as const) {
    if (!wanted.has(source)) continue;
    const at = deps.release;
    if (at === undefined || "unread" in at) {
      found.unread.push({ source, why: at === undefined ? "nothing on this run read the release" : at.unread });
    } else if (source === "releaseBucket") {
      found.keep(source, at.bucket, (v) => BUCKET.test(v), "read from the base stack: its ReleaseBucketName output");
    } else {
      found.keep(
        source,
        at.release,
        (v) => RELEASE_NAME.test(v),
        "the release the launcher verified and this run carries",
      );
    }
  }

  // The trail's log group and the source prefix, found when the hub act runs (section 3).
  if (wanted.has("trailLogGroupName") || wanted.has("trailLogGroupInAccount")) {
    await resolveTrailParameters(deps, found, wanted);
  }
  if (wanted.has("wardensecSourceAddressPrefix")) {
    await resolveSourcePrefix(deps, found);
  }

  if (wanted.has("signingHostname")) {
    await guardSigningHostname(deps, found);
  }

  const addressWanted = wants(wanted, ADDRESS_SOURCES);
  if (addressWanted.length > 0) {
    if (deps.approvedGuard) deps.approvedGuard.phase.site = "resolveAddress";
    await resolveAddress(deps, found, wanted, addressWanted);
    if (deps.approvedGuard) deps.approvedGuard.phase.site = "resolveEstate";
  }

  const nodeWanted = wants(wanted, [
    "clusterPrivateSubnetIds",
    "clusterPodIdentityAddon",
    "clusterExistingOidcProviderArn",
  ]);
  if (nodeWanted.length > 0 && deps.planSharedNetwork === true) {
    await resolveClusterAct(deps, nodeWanted, found);
    await sayEbsDefaultKey(deps, found);
  }

  const clusterWanted = wants(wanted, [
    "clusterVpcId",
    "clusterSecurityGroupId",
    "clusterOidcIssuerHost",
    "clusterEndpointSubnetIds",
    "clusterAuditLogGroup",
  ]);
  const vpcWanted = wants(wanted, [
    "vpcRouteTableIds",
    SHARED_REUSE,
    "vpcEndpointIngressCidr",
    "vpcNatEgressCidrs",
    "vpcS3EndpointId",
  ]);
  let vpcId: string | null = null;
  // Whether the cluster answered at all, which is not the same question as whether it named a VPC.
  let clusterRead = false;
  let s3PathRead = false;
  if (clusterWanted.length > 0 || vpcWanted.length > 0 || wanted.has("clusterOidcProviderArn")) {
    const where = `read from your cluster ${answers.cluster}`;
    const read = await tried(() => deps.aws.call("eks", "DescribeCluster", { name: answers.cluster }, Cluster));
    if (!read.ok) {
      found.missed(
        [...clusterWanted, ...vpcWanted, ...wants(wanted, ["clusterOidcProviderArn"])],
        `${where}: ${read.why}`,
      );
    } else {
      clusterRead = true;
      const c = read.value.cluster;
      vpcId = c?.resourcesVpcConfig?.vpcId ?? null;
      if (wanted.has("clusterVpcId")) found.keep("clusterVpcId", vpcId ?? "", (v) => VPC_ID.test(v), where);
      if (wanted.has("clusterSecurityGroupId")) {
        found.keep(
          "clusterSecurityGroupId",
          c?.resourcesVpcConfig?.clusterSecurityGroupId,
          (v) => SG_ID.test(v),
          where,
        );
      }
      if (wanted.has("clusterEndpointSubnetIds")) {
        // An interface endpoint takes AT MOST ONE subnet per availability zone, and a cluster's subnet list usually has
        // several in each.
        const ids = c?.resourcesVpcConfig?.subnetIds ?? [];
        // The node's subnets are read in the same call: a node subnet outside the cluster's own list still names the
        // zone the model endpoint has to share with the node.
        const nodeIds = await nodeSubnetIdsOf(deps);
        const both = [...new Set([...ids, ...nodeIds])];
        const read = await tried(() => deps.aws.call("ec2", "DescribeSubnets", { SubnetIds: both }, Subnets));
        if (!read.ok) {
          found.unread.push({ source: "clusterEndpointSubnetIds", why: `${where}: reading its subnets ${read.why}` });
        } else {
          const every = (read.value.Subnets ?? []).filter((n) => SUBNET_ID.test(n.SubnetId ?? ""));
          const all = every.filter((n) => ids.includes(n.SubnetId ?? ""));
          const byZone = new Map<string, string>();
          for (const zone of [...new Set(all.map((n) => n.AvailabilityZone ?? ""))].sort()) {
            const inZone = all.filter((n) => (n.AvailabilityZone ?? "") === zone);
            const private_ = inZone.filter((n) => n.MapPublicIpOnLaunch !== true);
            const pick = (private_.length > 0 ? private_ : inZone).map((n) => n.SubnetId ?? "").sort()[0];
            if (pick !== undefined && pick !== "") byZone.set(zone, pick);
          }
          const nodeZones = new Set(
            nodeIds.flatMap((id) => every.filter((n) => n.SubnetId === id)).map((n) => n.AvailabilityZone ?? ""),
          );
          const zones = endpointZones([...byZone.keys()], nodeZones);
          found.keep(
            "clusterEndpointSubnetIds",
            zones.map((z) => byZone.get(z)).join(","),
            LIST_OF(SUBNET_ID),
            `${where}: one private subnet in each of ${zones.length === byZone.size ? `its ${zones.length}` : `${zones.length} of its ${byZone.size}`} availability zones${nodeZones.size > 0 ? ", the node's zone first" : ""}`,
          );
        }
      }
      if (wanted.has("clusterAuditLogGroup")) {
        // EKS writes the control-plane log types it is told to into /aws/eks/<cluster>/cluster.
        const audit = (c?.logging?.clusterLogging ?? []).some(
          (l) => l.enabled === true && (l.types ?? []).includes("audit"),
        );
        if (audit) {
          found.keep(
            "clusterAuditLogGroup",
            `/aws/eks/${answers.cluster}/cluster`,
            (v) => AUDIT_LOG_GROUP.test(v),
            `${where}: it sends its audit log to CloudWatch Logs`,
          );
        } else {
          found.values.set("clusterAuditLogGroup", "");
          found.provenance.set(
            "clusterAuditLogGroup",
            `${where}: it does not send its audit log, so no audit detector is created. This is a gap: turn on the cluster's audit logging and re-run this step`,
          );
        }
      }
      if (wanted.has("clusterOidcIssuerHost")) {
        // The template takes the issuer without its scheme, which is what the hub's trust policies compare against.
        const issuer = (c?.identity?.oidc?.issuer ?? "").replace(/^https:\/\//, "");
        found.keep("clusterOidcIssuerHost", issuer, (v) => OIDC_HOST.test(v), where);
      }
      if (wanted.has("clusterOidcProviderArn")) {
        // Spelled, not searched for: setup holds iam:GetOpenIDConnectProvider, not iam:ListOpenIDConnectProviders, and the
        // ARN is fully determined by the issuer host.
        const issuer = (c?.identity?.oidc?.issuer ?? "").replace(/^https:\/\//, "");
        if (!OIDC_HOST.test(issuer)) {
          found.unread.push({
            source: "clusterOidcProviderArn",
            why: `${where} reported no OIDC issuer, so its provider ARN could not be formed`,
          });
        } else {
          const arn = `arn:${deps.partition}:iam::${deps.account}:oidc-provider/${issuer}`;
          const got = await tried(() =>
            deps.aws.call("iam", "GetOpenIDConnectProvider", { OpenIDConnectProviderArn: arn }, z.unknown()),
          );
          if (!got.ok) {
            // Only IAM's missing-entity response shows an unregistered provider. A denied read can hide a provider
            // that is already registered.
            found.unread.push({
              source: "clusterOidcProviderArn",
              why: got.iamEntityAbsent
                ? `${answers.cluster}'s OIDC provider is not registered in this account: ${got.why} — run \`eksctl utils associate-iam-oidc-provider\` first`
                : `read from IAM: whether ${answers.cluster}'s OIDC provider ${arn} is registered could not be read: ${got.why}`,
            });
          } else {
            found.keep(
              "clusterOidcProviderArn",
              arn,
              (v) => OIDC_ARN.test(v),
              `read from IAM: ${answers.cluster}'s OIDC issuer is registered as a provider in this account`,
            );
          }
        }
      }
    }
  }

  if (vpcWanted.length > 0 && clusterRead) {
    if (vpcId === null) {
      found.missed(vpcWanted, `the cluster ${answers.cluster} did not report a VPC, so nothing in it could be read`);
    } else {
      const where = `read from VPC ${vpcId}`;
      if (wanted.has("vpcEndpointIngressCidr")) {
        // Private DNS sends a caller on any of the VPC's CIDRs to the endpoints, so the group admits every one.
        const read = await tried(() => vpcCidrs(deps.aws, vpcId));
        if (!read.ok) found.unread.push({ source: "vpcEndpointIngressCidr", why: `${where}: ${read.why}` });
        else found.keep("vpcEndpointIngressCidr", read.value.join(","), (v) => ENDPOINT_INGRESS_CIDRS.test(v), where);
      }
      if (wanted.has("vpcRouteTableIds") || wanted.has("vpcS3EndpointId") || wanted.has(SHARED_REUSE)) {
        s3PathRead = true;
        await resolveS3Path(deps, found, wanted, vpcId);
      }
      if (wanted.has("vpcNatEgressCidrs")) {
        const read = await tried(() =>
          callAllListed(
            deps.aws,
            "ec2",
            "DescribeNatGateways",
            { Filter: [{ Name: "vpc-id", Values: [vpcId] }] },
            NatGateways,
            "NatGateways",
          ),
        );
        if (!read.ok) found.unread.push({ source: "vpcNatEgressCidrs", why: `${where}: ${read.why}` });
        else {
          const ips = (read.value.NatGateways ?? [])
            .filter((g) => g.State === "available")
            .flatMap((g) => (g.NatGatewayAddresses ?? []).map((a) => a.PublicIp ?? ""))
            .filter((ip) => /^([0-9]{1,3}\.){3}[0-9]{1,3}$/.test(ip))
            .map((ip) => `${ip}/32`);
          found.keep(
            "vpcNatEgressCidrs",
            [...new Set(ips)].join(","),
            LIST_OF(CIDR),
            `${where}: its NAT gateways' addresses`,
          );
        }
      }
    }
  }
  if (!s3PathRead) {
    holdUnjudgedReuse(deps, found, wants(wanted, ["vpcRouteTableIds", "vpcS3EndpointId"]));
    if (deps.hosting === "eks" && wanted.has(SHARED_REUSE)) {
      found.unread.unshift({
        source: SHARED_REUSE,
        why: "The cluster's VPC could not be read. Use Fargate hosting or restore the VPC read.",
        code: raiseSetupRefusal(SHARED_ENDPOINTS, "PREFLIGHT"),
        refuseDefault: true,
        refuseTyped: true,
      });
    }
  }

  if (nodeWanted.length > 0 && deps.planSharedNetwork !== true) {
    await resolveClusterAct(deps, nodeWanted, found);
    await sayEbsDefaultKey(deps, found);
  }

  if (wanted.has("baseNodeRoleArn")) await resolveNodeRole(deps, found);

  if (wanted.has("managementAccount")) {
    const placement = await readOrganizationPlacement(deps.aws, deps.account);
    if (
      placement.kind === "unread" &&
      placement.denied &&
      deps.answers.watchScope === "this-account" &&
      deps.setupOrganizationId === ""
    ) {
      found.values.set("managementAccount", "false");
      found.provenance.set(
        "managementAccount",
        "Organizations denied the placement read. Setup is scoped to this account.",
      );
    } else if (placement.kind === "unread")
      found.unread.push({ source: "managementAccount", why: placement.why, refuseDefault: true, refuseTyped: true });
    else {
      found.values.set("managementAccount", String(placement.kind === "management"));
      found.provenance.set("managementAccount", "read from AWS Organizations");
    }
  }
  if (wanted.has("organizationId") && deps.setupOrganizationId !== undefined) {
    found.values.set("organizationId", deps.setupOrganizationId);
    found.provenance.set("organizationId", "from the approved Watch scope");
  } else if (wanted.has("organizationId")) {
    const read = await tried(() => deps.aws.call("organizations", "DescribeOrganization", {}, Organization));
    if (!read.ok && read.code === NOT_IN_ORGANIZATION) {
      found.values.set("organizationId", "");
      found.provenance.set("organizationId", ORGANIZATION_NONE);
    } else if (!read.ok) {
      found.unread.push({
        source: "organizationId",
        why: `reading this account's organization: ${read.why}`,
        defaultApplies: ORGANIZATION_DEFAULT,
        refuseDefault: true,
      });
    } else {
      const id = read.value.Organization?.Id;
      found.keep("organizationId", id, (v) => ORG_ID.test(v), "read from your AWS organization");
    }
  }

  const signInOutputs = [
    ["foundationEdgeUserPoolId", "EdgeUserPoolId", /^[a-z0-9-]+_[A-Za-z0-9]+$/],
    [
      "foundationEdgeUserPoolArn",
      "EdgeUserPoolArn",
      new RegExp(`^arn:aws:cognito-idp:${deps.region}:${deps.account}:userpool/${deps.region}_[A-Za-z0-9]+$`),
    ],
    ["foundationEdgeClientId", "EdgeClientId", /^[a-z0-9]{1,128}$/],
    [
      "foundationConfirmKeyArn",
      "ConfirmKeyArn",
      new RegExp(`^arn:aws:kms:${deps.region}:${deps.account}:key/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`),
    ],
    ["baseSecretsKeyArn", "SecretsKeyArn", /^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key\/[a-f0-9-]{36}$/],
    ["foundationEdgeDomain", "EdgeDomain", /^wardensec-edge-[a-z2-7]{8}$/],
    [
      "foundationEdgeWebAclArn",
      "EdgeWebAclArn",
      new RegExp(`^arn:aws:wafv2:${deps.region}:${deps.account}:regional/webacl/wardensec-edge/[a-f0-9-]{36}$`),
    ],
  ] as const;
  for (const [source, key, pattern] of signInOutputs) {
    if (!wanted.has(source)) continue;
    const name = key === "EdgeWebAclArn" || key === "ConfirmKeyArn" ? "wardensec-boundaries" : STACK_NAMES.base;
    const stack = await tried(() => readExecutedStack(deps.aws, name));
    const value = stack.ok ? stack.value?.outputs[key] : undefined;
    if (!value || !pattern.test(value) || (deps.typed?.[key] !== undefined && deps.typed[key] !== value))
      found.unread.push({
        source,
        why: `The administrator stack must identify ${key}.`,
        refuseDefault: true,
        refuseTyped: true,
      });
    else found.keep(source, value, (v) => v === value, `${key} from ${name}`);
  }
  if (wanted.has("baseLedgerKeyArn")) {
    const base = await tried(() => readExecutedStack(deps.aws, STACK_NAMES.base));
    const key = base.ok ? base.value?.outputs.LedgerKeyArn : undefined;
    if (
      key === undefined ||
      !key.startsWith(`arn:aws:kms:${deps.region}:${deps.account}:key/`) ||
      !/^[a-f0-9-]{36}$/.test(key.split("/")[1] ?? "") ||
      (deps.typed?.LedgerKeyArn !== undefined && deps.typed.LedgerKeyArn !== key)
    ) {
      found.unread.push({
        source: "baseLedgerKeyArn",
        why: "The administrator base must identify the retained ledger key.",
        refuseDefault: true,
        refuseTyped: true,
      });
    } else found.keep("baseLedgerKeyArn", key, (v) => v === key, "LedgerKeyArn from the administrator base");
  }
  if (wanted.has("installId")) {
    await resolveInstallId(deps, found);
  }

  if (wanted.has("authorityGeneration")) {
    await resolveAuthorityGeneration(deps, found);
  }

  if (wanted.has("genesisCommitment")) {
    await resolveGenesisCommitment(deps, found);
  }

  if (wanted.has("genesisReissue")) {
    await resolveGenesisReissue(deps, found);
  }

  if (wanted.has("authorityGenerationNext") || wanted.has("genesisNewGeneration")) {
    await resolveNewGeneration(deps, found, wanted);
  }

  if (NOTARY_SOURCES.some(([source]) => wanted.has(source))) {
    await resolveNotaryCode(deps, found, wanted);
  }

  if (wanted.has("defendEnabled")) {
    await resolveDefendEnabled(deps, found);
  }

  if (CARRIED_SOURCES.some(([source]) => wanted.has(source))) await resolveCarried(deps, found, wanted);
  if (wanted.has("proxiedRegions")) await resolveProxiedRegions(deps, found);
  if (wanted.has("auditHubRegion")) {
    found.keep(
      "auditHubRegion",
      deps.region,
      (v) => /^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$/.test(v),
      "the home Region of this install's hub stack",
    );
  }

  // Act A17's: the Defend stack's inputs, each read, read back or refused until typed.
  if ([...wanted].some(isDefendSource)) {
    const d = await resolveDefendSources(deps, wanted);
    for (const [source, value] of d.values) found.values.set(source, value);
    for (const [source, where] of d.provenance) found.provenance.set(source, where);
    found.unread.push(...d.unread);
  }

  // The roles the hub names.
  for (const source of ["deployRoleArn", "installerRoleArn"] as const) {
    if (!wanted.has(source)) continue;
    let name = "Wardensec-Installer";
    if (source === "deployRoleArn") {
      const base = await tried(() => readStack(deps.aws, STACK_NAMES.base, undefined, { conclusive: true }));
      const output = base.ok ? base.value?.outputs.DeployRoleArn : undefined;
      const prefix = `arn:${deps.partition}:iam::${deps.account}:role/`;
      name = output === prefix + SERIAL_DEPLOY_ROLE_NAME ? SERIAL_DEPLOY_ROLE_NAME : DEPLOY_ROLE_NAME;
      if (!base.ok || !base.value || base.value.status === "REVIEW_IN_PROGRESS" || output !== prefix + name) {
        found.unread.push({ source, why: base.ok ? "the base stack's DeployRoleArn could not be verified" : base.why });
        continue;
      }
    }
    const read = await tried(() => deps.aws.call("iam", "GetRole", { RoleName: name }, RoleWithArn));
    if (!read.ok) {
      found.unread.push({
        source,
        why: `looking for the base stack's role ${name}: ${read.why} — create the base stack first`,
      });
    } else {
      found.keep(
        source,
        read.value.Role.Arn,
        (v) => v === `arn:${deps.partition}:iam::${deps.account}:role/${name}`,
        `read from IAM: the base stack's role ${name} exists in this account`,
      );
    }
  }
  if (wanted.has("auditorRoleName")) {
    const signIn = await tried(() => readExecutedStack(deps.aws, SIGN_IN_STACK));
    const name = OPERATOR_ROLE_DEFAULTS.AuditorRoleName;
    const arn = `arn:${deps.partition}:iam::${deps.account}:role/${name}`;
    const prefix = `arn:${deps.partition}:cloudformation:${deps.region}:${deps.account}:stack/${SIGN_IN_STACK}/`;
    const stack = signIn.ok ? signIn.value : null;
    const installId = found.values.get("installId");
    if (
      !signIn.ok ||
      (stack !== null &&
        (!stack.id.startsWith(prefix) ||
          stack.roleArn !== undefined ||
          !/^[a-z2-7]{8}$/.test(stack.parameters.InstallId ?? "") ||
          (installId !== undefined && stack.parameters.InstallId !== installId) ||
          (stack.parameters.OperatorRoles === "create" && stack.outputs.AuditorRoleArn !== arn)))
    ) {
      found.unread.push({
        source: "auditorRoleName",
        why: "The administrator sign-in stack's auditor role could not be verified.",
        refuseDefault: true,
      });
    } else {
      const value = stack?.outputs.AuditorRoleArn === arn ? name : "";
      found.values.set("auditorRoleName", value);
      found.provenance.set("auditorRoleName", "read from the administrator sign-in stack");
    }
  }

  // The analyst and operator roles are optional (empty names none). Only IAM answering that the role does not exist
  // leaves one empty; a refused read is not that answer, because empty would take a named role's grants away on a
  // re-run, so the act is then refused until the value is typed.
  for (const [source, key] of Object.entries(OPTIONAL_OPERATOR_ROLES)) {
    if (!wanted.has(source as ParameterSource)) continue;
    const name = OPERATOR_ROLE_DEFAULTS[key];
    const read = await tried(() => deps.aws.call("iam", "GetRole", { RoleName: name }, Role));
    if (!read.ok && read.iamEntityAbsent) {
      found.values.set(source as ParameterSource, "");
      found.provenance.set(
        source as ParameterSource,
        `read from IAM: no role named ${name} exists in this account, so the hub names none and grants it nothing`,
      );
    } else if (!read.ok) {
      found.unread.push({
        source: source as ParameterSource,
        why: `looking for the role ${name}: ${read.why} — pass --parameter ${key}= followed by the role's name, or ${key}= alone for none`,
        defaultApplies: '""',
        refuseDefault: true,
      });
    } else {
      found.keep(
        source as ParameterSource,
        read.value.Role.RoleName,
        (v) => ROLE_NAME.test(v),
        `read from IAM: the role ${name} exists in this account`,
      );
    }
  }

  return found.done();
}

// What the card says about an unread source: a parameter missing from both card and plan is a failure nobody sees.

type Trail = NonNullable<z.infer<typeof Trails>["trailList"]>[number];

/** The trail log group this install watches: one in this account and region first, an organisation trail first. */
export function chooseTrailGroup(
  trails: readonly Trail[],
  account: string,
  region: string,
  selected?: string,
  partition = "aws",
): { group: string; trail: string } | null {
  return (
    trailGroupCandidates(trails, account, region, partition, selected).find(({ group }) => LOG_GROUP.test(group)) ??
    null
  );
}

function trailGroupCandidates(
  trails: readonly Trail[],
  account: string,
  region: string,
  partition: string,
  selected?: string,
): { group: string; trail: string }[] {
  return trails
    .map((t) => ({ t, parts: TRAIL_LOG_GROUP_ARN.exec((t.CloudWatchLogsLogGroupArn ?? "").trim()) }))
    .filter(
      (c): c is { t: Trail; parts: RegExpExecArray } =>
        c.parts?.[0].startsWith(`arn:${partition}:logs:`) === true &&
        c.parts[1] === region &&
        c.parts[2] === account &&
        (selected === undefined || c.parts[3] === selected),
    )
    .map(({ t, parts }) => ({
      group: parts[3] as string,
      trail: (t.Name ?? t.TrailARN ?? "an unnamed trail").trim(),
      org: t.IsOrganizationTrail === true,
      multi: t.IsMultiRegionTrail === true,
    }))
    .sort(
      (a, b) =>
        Number(b.org) - Number(a.org) ||
        Number(b.multi) - Number(a.multi) ||
        (a.trail < b.trail ? -1 : a.trail > b.trail ? 1 : 0),
    )
    .map(({ group, trail }) => ({ group, trail }));
}

const readTrails = (deps: ResolveDeps) =>
  tried(() => deps.aws.call("cloudtrail", "DescribeTrails", { includeShadowTrails: true }, Trails));

async function resolveTrailParameters(
  deps: ResolveDeps,
  found: Found,
  wanted: ReadonlySet<ParameterSource>,
): Promise<void> {
  const selected = deps.typed?.TrailLogGroupName ?? deps.answers.trailLogGroupName;
  if (selected !== undefined && !LOG_GROUP.test(selected)) {
    found.unread.push({
      source: "trailLogGroupName",
      why: "--parameter TrailLogGroupName needs a valid log group name of at most 58 characters",
      refuseDefault: true,
      refuseTyped: true,
    });
    return;
  }
  const read = await readTrails(deps);
  const candidates = read.ok
    ? trailGroupCandidates(read.value.trailList, deps.account, deps.region, deps.partition ?? "aws", selected)
    : [];
  const match = candidates.find(({ group }) => LOG_GROUP.test(group)) ?? null;
  const local = match !== null;
  const hiddenDestination =
    read.ok &&
    selected === undefined &&
    read.value.trailList.some((trail) => {
      const owner = /^arn:aws[a-z-]*:cloudtrail:[^:]+:(\d{12}):trail\//.exec(trail.TrailARN ?? "")?.[1];
      return (
        trail.IsOrganizationTrail === true &&
        !trail.CloudWatchLogsLogGroupArn &&
        owner !== undefined &&
        owner !== deps.account
      );
    });
  let why = NO_TRAIL_PLAN;
  if (!read.ok) {
    why = `Listing this account's trails ${read.why}. Warden could not check the selected group and installs without its two trail alarms.`;
    if (selected === undefined && wanted.has("trailLogGroupName")) {
      found.unread.push({ source: "trailLogGroupName", why, refuseDefault: true });
    }
  } else if (match !== null) {
    why = `The trail ${/^[\w.-]{1,128}$/.test(match.trail) ? match.trail : "(name withheld)"} is configured to deliver to ${match.group} in this account and ${deps.region}. Warden creates its two trail alarms. Setup did not check logging status.`;
  } else if (candidates.length > 0) {
    why =
      "The trail delivers to a log group whose name exceeds Warden's 58-character limit. Setup will leave both trail alarms off. To enable them, configure the trail to deliver to a log group in this account and Region with a shorter name, then plan setup again.";
  } else if (
    read.value.trailList.some((trail) => {
      if (trail.IsOrganizationTrail !== true) return false;
      const arn = trail.CloudWatchLogsLogGroupArn?.trim() ?? "";
      const group = TRAIL_LOG_GROUP_ARN.exec(arn);
      return (
        group !== null &&
        arn.startsWith(`arn:${deps.partition ?? "aws"}:logs:`) &&
        group[2] !== deps.account &&
        (selected === undefined || group[3] === selected)
      );
    })
  ) {
    why =
      "The organization trail is configured to deliver to a log group in another account. Warden installs without its two trail alarms here.";
  } else if (hiddenDestination) {
    why = "The organization trail is managed in another account. Warden installs without its two trail alarms here.";
  } else if (selected !== undefined) {
    why = `No trail was found configured to deliver to ${selected} in this account and Region. Warden installs without its two trail alarms.`;
  }
  if (wanted.has("trailLogGroupName") && (read.ok || selected !== undefined)) {
    found.keep("trailLogGroupName", match?.group ?? NO_TRAIL_GROUP, (v) => LOG_GROUP.test(v), why);
  }
  if (wanted.has("trailLogGroupInAccount")) {
    found.values.set("trailLogGroupInAccount", String(local));
    if (read.ok && !local && selected !== undefined) {
      const destination = read.value.trailList
        .map((t) => TRAIL_LOG_GROUP_ARN.exec(t.CloudWatchLogsLogGroupArn ?? ""))
        .find((parts) => parts?.[3] === selected);
      if (destination) why += ` CloudTrail lists that group in account ${destination[2]}, ${destination[1]}.`;
      else if (read.value.trailList.length > 0 && read.value.trailList.every((t) => !t.CloudWatchLogsLogGroupArn))
        why += " CloudTrail lists no CloudWatch Logs destination for any of its trails.";
    }
    found.provenance.set("trailLogGroupInAccount", why);
    const flag = deps.typed?.TrailLogGroupInAccount;
    if (flag !== undefined && flag !== String(local)) {
      found.unread.push({
        source: "trailLogGroupInAccount",
        why: `--parameter TrailLogGroupInAccount=${flag === "true" || flag === "false" ? flag : "(invalid)"} contradicts the alarm setting supported by this read. Remove that flag and read the plan again.`,
        refuseDefault: true,
        refuseTyped: true,
      });
    }
  }
}

/**
 * The dotted prefix that covers every one of the node group's subnets and nothing narrower than an octet can say: the
 * longest prefix on an octet boundary that each CIDR's own mask reaches and all of them share.
 */
export function sourcePrefixOf(cidrs: readonly string[]): string | null {
  if (cidrs.length === 0) return null;
  const parsed: { octets: string[]; whole: number }[] = [];
  for (const cidr of cidrs) {
    const m = /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\/([0-9]{1,2})$/.exec(cidr.trim());
    if (m === null) return null;
    const mask = Number(m[5]);
    if (mask > 32 || m.slice(1, 5).some((o) => Number(o) > 255)) return null;
    parsed.push({ octets: m.slice(1, 5) as string[], whole: Math.min(3, Math.floor(mask / 8)) });
  }
  let n = Math.min(...parsed.map((p) => p.whole));
  const first = parsed[0] as { octets: string[] };
  while (n > 0 && !parsed.every((p) => p.octets.slice(0, n).join(".") === first.octets.slice(0, n).join("."))) n--;
  if (n < 2) return null;
  return `${first.octets.slice(0, n).join(".")}.`;
}

const Nodegroup = z.object({ nodegroup: z.object({ subnets: z.array(z.string()).optional() }).optional() });

async function resolveSourcePrefix(deps: ResolveDeps, found: Found): Promise<void> {
  const chosen = deps.answers.wardensecSourceAddressPrefix;
  if (chosen !== undefined) {
    found.keep(
      "wardensecSourceAddressPrefix",
      chosen,
      (v) => /^([0-9]{1,3}\.){1,3}$/.test(v),
      'your --expert choice "wardensecSourceAddressPrefix"',
    );
    return;
  }
  const group = nodeGroupOf(deps.answers);
  const where = `read from the node group ${group} in your cluster ${deps.answers.cluster}`;
  const expert =
    "Set it with `warden setup answers --expert --set wardensecSourceAddressPrefix=<prefix>`, like 10.42.7.";
  const ng = await tried(() =>
    deps.aws.call("eks", "DescribeNodegroup", { clusterName: deps.answers.cluster, nodegroupName: group }, Nodegroup),
  );
  if (!ng.ok) {
    found.unread.push({ source: "wardensecSourceAddressPrefix", why: `${where}: ${ng.why}. ${expert}` });
    return;
  }
  const ids = (ng.value.nodegroup?.subnets ?? []).filter((id) => SUBNET_ID.test(id));
  if (ids.length === 0) {
    found.unread.push({ source: "wardensecSourceAddressPrefix", why: `${where}: it names no subnet. ${expert}` });
    return;
  }
  const sn = await tried(() => deps.aws.call("ec2", "DescribeSubnets", { SubnetIds: ids }, SubnetsWithRoutes));
  if (!sn.ok) {
    found.unread.push({
      source: "wardensecSourceAddressPrefix",
      why: `${where}: reading its subnets ${sn.why}. ${expert}`,
    });
    return;
  }
  const cidrs = (sn.value.Subnets ?? []).map((n) => n.CidrBlock ?? "");
  const prefix = cidrs.length === ids.length ? sourcePrefixOf(cidrs) : null;
  if (prefix === null) {
    found.unread.push({
      source: "wardensecSourceAddressPrefix",
      why: `${where}: its subnets (${cidrs.join(", ") || "none read"}) share no prefix of two octets or more, which would call other workloads' DNS Warden's own. ${expert}`,
    });
    return;
  }
  found.keep(
    "wardensecSourceAddressPrefix",
    prefix,
    (v) => SOURCE_PREFIX.test(v),
    `${where}: the prefix its subnets ${cidrs.join(", ")} share`,
  );
}

/** What `warden setup answers` confirms and finds before it writes the file. */
export type Discovery =
  | {
      readonly ok: true;
      readonly cluster: string;
      readonly whereDnsLives: "route53-here" | "elsewhere";
      readonly lines: readonly string[];
    }
  | { readonly ok: false; readonly lines: readonly string[] };

const ClusterList = z.object({ clusters: z.array(z.string()).optional() });

export async function setupClusters(aws: Pick<SetupAws, "call">, region: string) {
  const listed = await tried(() => callAllListed(aws, "eks", "ListClusters", {}, ClusterList, "clusters"));
  return listed.ok
    ? { ok: true as const, clusters: [...(listed.value.clusters ?? [])].sort() }
    : {
        ok: false as const,
        lines: [`Warden could not list the EKS clusters in ${region}: ${listed.why}. Nothing was written.`],
      };
}

/** Confirms the EKS cluster and finds where the parent domain is served for the flag-based answers command. */
export async function discoverAnswers(d: {
  readonly aws: Pick<SetupAws, "call">;
  readonly region: string;
  readonly zone: string;
  readonly cluster?: string;
  readonly whereDnsLives?: "route53-here" | "elsewhere";
}): Promise<Discovery> {
  const listed = await setupClusters(d.aws, d.region);
  if (!listed.ok) return listed;
  const { clusters } = listed;
  const lines: string[] = [];
  let cluster: string;
  if (clusters.length === 0) {
    return {
      ok: false,
      lines: [
        `${d.region} has no EKS cluster, and Warden runs in one. Run this again in the region that has yours:`,
        "Use the Region option on the setup answers command.",
        "Nothing was written.",
      ],
    };
  }
  if (d.cluster !== undefined) {
    if (!clusters.includes(d.cluster)) {
      return {
        ok: false,
        lines: [`${d.region} has no cluster called ${d.cluster}. It has: ${clusters.join(", ")}. Nothing was written.`],
      };
    }
    cluster = d.cluster;
    lines.push(`  cluster          ${cluster} (your pick in ${d.region})`);
  } else if (clusters.length === 1) {
    cluster = clusters[0] as string;
    lines.push(`  region           ${d.region} (your session's)`, `  cluster          ${cluster} (the only one there)`);
  } else {
    return {
      ok: false,
      lines: [
        `${d.region} has ${clusters.length} EKS clusters. Pick the one Warden runs in:`,
        ...clusters.map((c) => `  --cluster ${c}`),
        "Nothing was written.",
      ],
    };
  }
  if (d.whereDnsLives !== undefined) {
    lines.push(`  whereDnsLives    ${d.whereDnsLives} (your --expert choice)`);
    return { ok: true, cluster, whereDnsLives: d.whereDnsLives, lines };
  }
  const dns = await discoverSetupDns(d.aws, d.zone);
  return dns.ok ? { ...dns, cluster, lines: [...lines, ...dns.lines] } : dns;
}

type DnsDiscovery =
  | { ok: true; whereDnsLives: "route53-here" | "elsewhere"; lines: readonly string[]; say: string }
  | Extract<Discovery, { ok: false }>;

export async function discoverSetupDns(aws: Pick<SetupAws, "call">, zone: string): Promise<DnsDiscovery> {
  const lines: string[] = [];
  const own = `${zone}.`;
  const unread = (name: string, why: string): DnsDiscovery => ({
    ok: false,
    lines: [
      `Warden could not look up ${name} in Route 53: ${why}.`,
      "Say where it lives with --expert --where-dns-lives <route53-here|elsewhere>. Nothing was written.",
    ],
  });
  const cut = await readClosestPublicZoneCut(aws as SetupAws, zone, {
    resolveOwnZoneId: async () => ownZoneId({ aws: aws as SetupAws }),
  });
  if (cut.classification === "unread") return unread(own, cut.why);
  if (cut.classification === "route53") {
    if (cut.zoneName === zone.toLowerCase().replace(/\.$/, "")) {
      const ids = cut.matchingZoneIds.filter((id) => id !== "").join(", ");
      const held =
        cut.matchingZoneIds.length === 1
          ? `the zone ${own} (${ids}); A08 uses it`
          : `${cut.matchingZoneIds.length} zones ${own} (${ids})`;
      lines.push(`  whereDnsLives    route53-here (this account's Route 53 already holds ${held})`);
      return {
        ok: true,
        whereDnsLives: "route53-here",
        lines,
        say: `Console DNS: Route 53 in this account already holds ${zone}.`,
      };
    }
    const parent = `${cut.zoneName}.`;
    lines.push(`  whereDnsLives    route53-here (this account's Route 53 serves ${parent})`);
    return {
      ok: true,
      whereDnsLives: "route53-here",
      lines,
      say: `Console DNS: Route 53 in this account serves ${cut.zoneName}.`,
    };
  }
  if (cut.ownZoneId !== null) {
    lines.push(
      `  whereDnsLives    elsewhere (${cut.ownZoneId} is the zone A08 made for ${own}; A09 prints its NS records)`,
    );
    return {
      ok: true,
      whereDnsLives: "elsewhere",
      lines,
      say: `Console DNS: the zone an earlier setup made for ${zone}; its four name servers go where your domain is served.`,
    };
  }
  const detail =
    cut.delegationState === "delegated-elsewhere" && cut.parentZone !== null
      ? `${cut.parentZone.name} (${cut.parentZone.id}) delegates ${cut.cutZone} outside this account; one guided step adds four NS records at your registrar`
      : `${cut.cutZone}. is not served by this account's Route 53; one guided step adds four NS records at your registrar`;
  lines.push(`  whereDnsLives    elsewhere (${detail})`);
  return {
    ok: true,
    whereDnsLives: "elsewhere",
    lines,
    say: `Console DNS: ${cut.cutZone} is served outside this account; you add four name servers there when asked.`,
  };
}

/** The edge stack's ids (alb, user pool, client, target groups): its ValuesForRender output, which the gate reads. */
export async function readEdgeIds(
  aws: Pick<ReadOnlyAws, "call">,
): Promise<{ readonly ok: true; readonly ids: ValuesForRender } | { readonly ok: false; readonly why: string }> {
  const read = await tried(() =>
    aws.call("cloudformation", "DescribeStacks", { StackName: STACK_NAMES.edge }, EdgeStackOutputs),
  );
  if (!read.ok) return { ok: false, why: `reading the console endpoint stack ${read.why}` };
  const text = read.value.Stacks?.[0]?.Outputs?.find((o) => o.OutputKey === "ValuesForRender")?.OutputValue;
  if (text === undefined) return { ok: false, why: "the console endpoint stack has no ValuesForRender output yet" };
  const parsed = parseValuesForRender(text);
  return parsed.ok ? { ok: true, ids: parsed.value } : { ok: false, why: `its ValuesForRender: ${parsed.issues[0]}` };
}

const EdgeStackOutputs = z.object({
  Stacks: z
    .array(
      z.object({
        Outputs: z.array(z.object({ OutputKey: z.string().optional(), OutputValue: z.string().optional() })).optional(),
      }),
    )
    .optional(),
});

export function unreadLine(unread: Unread): string {
  if (unread.code !== undefined)
    return `refused (${unread.code}): ${unread.why}; this step is not submitted until that changes`;
  if (unread.defaultApplies === undefined) return `not read: ${unread.why}; this parameter is left out`;
  if (unread.refuseDefault === true)
    return `not read: ${unread.why}; this step will not be submitted with the template's default (${unread.defaultApplies}) until you type the value`;
  return `not read: ${unread.why}; this parameter is left out, so the template's default applies: ${unread.defaultApplies}`;
}

// The two sentences about OrgId (12). Exported for the act's own test.
export const ORGANIZATION_NONE =
  "read from AWS Organizations: this account is in no organization, so the hub's endpoint policies are pinned to this account (and the Watchdog account, when there is one)";
export const ORGANIZATION_DEFAULT =
  "no organization, which pins every endpoint policy to this account and refuses the organization's other accounts at the endpoints. If this account is in an organization, type --parameter OrgId=<its id>";

// The static half of the provenance table: sources whose sentence is the same on every estate.
export type StaticProvenance = Readonly<Record<NonAnswerSource, string | null>>;
