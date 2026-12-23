// Where Warden's S3 traffic goes, and the one judge of it: pure functions over facts already read, so every caller
// judges the path and the endpoint policy with the same rules.
//
// A gateway endpoint governs all S3 traffic of every route table it is attached to, so the hub creates one only on
// route tables PROVED to carry nothing but Warden's own interfaces; otherwise it reuses the gateway that already
// routes the node subnets, or creates none. The proof: the table is not the VPC's main table (an unassociated subnet
// created later joins it); every subnet on it is a Warden node subnet; no foreign S3 gateway routes it; every
// interface in those subnets is an EKS node of Warden's node group, a hub interface endpoint, or a Lambda or
// endpoint interface whose every group Warden's stacks created. It reads interfaces, not what runs on them (a pod
// tolerating the taint shares the node's interface), so the endpoint policy leaves every other principal as
// unrestricted as no endpoint would.
//
// "unread" is kept apart from a refusal so a re-run whose reads fail never removes an endpoint an earlier proof created.

import { parseUnknown } from "../json/parse.js";

export interface TableFact {
  id: string;
  main: boolean;
  subnetIds: readonly string[];
}

export interface EniFact {
  id: string;
  subnetId: string;
  interfaceType: string;
  instanceId: string | null;
  groupIds: readonly string[];
}

export interface S3PathFacts {
  tables: readonly TableFact[];
  /** Warden's node subnets, from the cluster stack. */
  nodeSubnetIds: readonly string[];
  /** Tables routed by an S3 gateway endpoint that is not the hub's own. */
  foreignRoutedTables: ReadonlySet<string>;
  /** Every network interface in the candidate subnets, or null when they could not all be read. */
  enis: readonly EniFact[] | null;
  /** ENI ids of the interface endpoints the hub stack created. */
  ownEndpointEnis: ReadonlySet<string>;
  /** Each attached instance's tags, or null when they could not be read. */
  instanceTags: ReadonlyMap<string, Readonly<Record<string, string>>> | null;
  /** The security groups Warden's own stacks created, or null when they could not be read. */
  wardenGroups: ReadonlySet<string> | null;
  cluster: string;
  nodeGroup: string;
}

export type S3TablesVerdict = { tables: string[] } | { tables: []; why: string; unread?: true };

/** The route tables in `facts.tables` whose subnets are candidates: the explicit associations of node subnets. */
export function candidateTables(tables: readonly TableFact[], nodeSubnetIds: readonly string[]): TableFact[] {
  return tables.filter((t) => t.subnetIds.some((s) => nodeSubnetIds.includes(s)));
}

/**
 * The route table each node subnet actually uses: its explicit association, else the VPC's main table. Null when a node
 * subnet has neither, which no VPC that read back whole can produce.
 */
export function nodeTablesOf(tables: readonly TableFact[], nodeSubnetIds: readonly string[]): string[] | null {
  const main = tables.find((t) => t.main);
  const out = new Set<string>();
  for (const s of nodeSubnetIds) {
    const t = tables.find((x) => x.subnetIds.includes(s)) ?? main;
    if (t === undefined) return null;
    out.add(t.id);
  }
  return [...out].sort();
}

// Interface types with no instance of their own: Warden's only through their groups.
const GROUP_OWNED_TYPES: ReadonlySet<string> = new Set(["lambda", "vpc_endpoint"]);

/**
 * The security groups only Warden's own stacks create, by stack and logical id. An interface with no instance of
 * its own is Warden's only when every group it carries is one of these.
 */
export const WARDEN_GROUP_RESOURCES: readonly (readonly ["gate" | "hub", readonly string[]])[] = [
  ["gate", ["HandsSecurityGroup"]],
  ["hub", ["ChecksSecurityGroup", "EndpointSecurityGroup"]],
];

export type InterfaceFacts = Pick<
  S3PathFacts,
  "ownEndpointEnis" | "instanceTags" | "wardenGroups" | "cluster" | "nodeGroup"
> & {
  enis: readonly EniFact[];
};

export interface InterfaceOwner {
  instanceId: string | null;
  /** The attached instance's EKS tags, or null when there is no instance or its tags could not be read. */
  eks: { cluster: string | null; nodeGroup: string | null } | null;
  interfaceType: string;
  groupIds: readonly string[];
}

export type InterfaceJudgement = {
  id: string;
  subnetId: string;
  owner: InterfaceOwner;
} & (
  | { verdict: "ours"; basis: "hub_endpoint" | "node" | "own_groups" }
  | { verdict: "foreign"; basis: "instance_not_node" | "groups_not_own" | "no_owner" }
  | { verdict: "undecided"; basis: "instances_unread" | "groups_unread" }
);

/**
 * Each interface judged on its own: Warden's, foreign, or undecided because what decides it could not be read.
 */
export function judgeInterfaces(facts: InterfaceFacts, subnetIds?: readonly string[]): InterfaceJudgement[] {
  const enis = subnetIds === undefined ? facts.enis : facts.enis.filter((e) => subnetIds.includes(e.subnetId));
  return enis.map((e) => {
    const tags =
      e.instanceId === null || facts.instanceTags === null ? null : (facts.instanceTags.get(e.instanceId) ?? {});
    const owner: InterfaceOwner = {
      instanceId: e.instanceId,
      eks:
        tags === null
          ? null
          : { cluster: tags["eks:cluster-name"] ?? null, nodeGroup: tags["eks:nodegroup-name"] ?? null },
      interfaceType: e.interfaceType,
      groupIds: e.groupIds,
    };
    const base = { id: e.id, subnetId: e.subnetId, owner };
    if (facts.ownEndpointEnis.has(e.id)) return { ...base, verdict: "ours", basis: "hub_endpoint" };
    if (e.instanceId !== null) {
      if (tags === null) return { ...base, verdict: "undecided", basis: "instances_unread" };
      const node =
        e.interfaceType === "interface" &&
        tags["eks:cluster-name"] === facts.cluster &&
        tags["eks:nodegroup-name"] === facts.nodeGroup;
      return node
        ? { ...base, verdict: "ours", basis: "node" }
        : { ...base, verdict: "foreign", basis: "instance_not_node" };
    }
    if (GROUP_OWNED_TYPES.has(e.interfaceType)) {
      const groups = facts.wardenGroups;
      if (groups === null) return { ...base, verdict: "undecided", basis: "groups_unread" };
      return e.groupIds.length > 0 && e.groupIds.every((g) => groups.has(g))
        ? { ...base, verdict: "ours", basis: "own_groups" }
        : { ...base, verdict: "foreign", basis: "groups_not_own" };
    }
    return { ...base, verdict: "foreign", basis: "no_owner" };
  });
}

export function wardenOnlyTables(facts: S3PathFacts): S3TablesVerdict {
  const none = (why: string): S3TablesVerdict => ({ tables: [], why });
  const unread = (why: string): S3TablesVerdict => ({ tables: [], why, unread: true });
  if (facts.nodeSubnetIds.length === 0) return none("the cluster stack names no Warden node subnet");
  const explicit = new Set(facts.tables.flatMap((t) => t.subnetIds));
  if (facts.nodeSubnetIds.some((s) => !explicit.has(s))) {
    return none("a Warden node subnet uses the VPC's main route table, which every unassociated subnet shares");
  }
  const candidates = candidateTables(facts.tables, facts.nodeSubnetIds);
  for (const t of candidates) {
    if (t.main) return none(`${t.id} is the VPC's main route table`);
    const other = t.subnetIds.find((s) => !facts.nodeSubnetIds.includes(s));
    if (other !== undefined) return none(`${t.id} also routes ${other}, which is not a Warden node subnet`);
    if (facts.foreignRoutedTables.has(t.id)) return none(`${t.id} already routes S3 through another gateway endpoint`);
  }
  if (facts.enis === null) return unread("the network interfaces in Warden's node subnets could not all be read");
  const judged = judgeInterfaces({ ...facts, enis: facts.enis });
  // A measured stranger refuses even when another interface could not be judged.
  const foreign = judged.find((j) => j.verdict === "foreign");
  if (foreign !== undefined) {
    const type = foreign.owner.interfaceType || "no type";
    return none(`${foreign.subnetId} carries ${foreign.id} (${type}), which is not one of Warden's`);
  }
  const undecided = judged.find((j) => j.verdict === "undecided");
  if (undecided !== undefined) {
    return unread(
      undecided.basis === "instances_unread"
        ? "the instances in Warden's node subnets could not be read"
        : "Warden's own security groups could not be read",
    );
  }
  return { tables: candidates.map((t) => t.id).sort() };
}

export type S3Proof =
  | { kind: "proved"; tables: string[] }
  | { kind: "refused" | "unread"; why: string; nodeTables: string[] | null };

export function proofOf(verdict: S3TablesVerdict, nodeTables: string[] | null): S3Proof {
  if (verdict.tables.length > 0) return { kind: "proved", tables: verdict.tables };
  return {
    kind: "unread" in verdict && verdict.unread === true ? "unread" : "refused",
    why: "why" in verdict ? verdict.why : "",
    nodeTables,
  };
}

export interface EndpointFact {
  id: string;
  type: string;
  serviceName: string;
  state: string;
  routeTableIds: readonly string[];
  networkInterfaceIds: readonly string[];
}

/** An S3 gateway endpoint that is not the hub's own, with the route tables it routes. */
export interface GatewayFact {
  id: string;
  routeTableIds: readonly string[];
}

/**
 * The VPC's endpoints split by owner. The S3 gateway the hub reuses stays the customer's; every other available S3
 * gateway the hub's VpceIds do not name is foreign.
 */
export function classifyS3Endpoints(
  endpoints: readonly EndpointFact[],
  hubVpceIds: ReadonlySet<string>,
  reusedS3EndpointId: string,
): { foreign: GatewayFact[]; ownEndpointEnis: Set<string> } {
  const own = (e: EndpointFact) => hubVpceIds.has(e.id) && reusedS3EndpointId !== e.id;
  const isS3Gateway = (e: EndpointFact) =>
    e.type === "Gateway" && e.serviceName.endsWith(".s3") && e.state === "available";
  return {
    foreign: endpoints
      .filter((e) => isS3Gateway(e) && !own(e))
      .map((e) => ({ id: e.id, routeTableIds: e.routeTableIds })),
    ownEndpointEnis: new Set(
      endpoints.filter((e) => own(e) && e.type === "Interface").flatMap((e) => e.networkInterfaceIds),
    ),
  };
}

export interface HubS3Carried {
  /** RouteTableIds as carried, or undefined when the stack carries no such parameter. */
  routeTableIds: string | undefined;
  /** ReuseS3EndpointId, trimmed; empty when none is reused. */
  reuseS3EndpointId: string;
}

/**
 * The hub's RouteTableIds and ReuseS3EndpointId, planned together because each is only true beside the other. `keep`:
 * the proof could not be read and the hub has a path, so a re-run whose reads fail never removes an endpoint an earlier
 * proof created, nor guesses which gateway carries Warden's traffic. `several_gateways`: the hub can pin only one.
 */
export type S3PathPlan =
  | { kind: "create"; tables: string[]; routeTableIds: string; reuseS3EndpointId: "" }
  | { kind: "keep"; why: string; routeTableIds: string; reuseS3EndpointId: string }
  | { kind: "none"; why: string; nodeTables: string[]; routeTableIds: ""; reuseS3EndpointId: string }
  | { kind: "several_gateways"; endpointIds: string[] }
  | { kind: "not_read"; why: string };

export function planS3Path(proof: S3Proof, hub: HubS3Carried | null, foreign: readonly GatewayFact[]): S3PathPlan {
  if (proof.kind === "proved") {
    return { kind: "create", tables: proof.tables, routeTableIds: proof.tables.join(","), reuseS3EndpointId: "" };
  }
  const carried = hub?.routeTableIds;
  const keep =
    proof.kind === "unread" &&
    hub !== null &&
    carried !== undefined &&
    (proof.nodeTables === null || carried.trim() !== "");
  if (keep && hub !== null && carried !== undefined) {
    return { kind: "keep", why: proof.why, routeTableIds: carried.trim(), reuseS3EndpointId: hub.reuseS3EndpointId };
  }
  if (proof.nodeTables === null) return { kind: "not_read", why: proof.why };
  const nodeTables = new Set(proof.nodeTables);
  const routing = foreign
    .filter((e) => e.routeTableIds.some((t) => nodeTables.has(t)))
    .map((e) => e.id)
    .sort();
  if (routing.length > 1) return { kind: "several_gateways", endpointIds: routing };
  return {
    kind: "none",
    why: proof.why,
    nodeTables: proof.nodeTables,
    routeTableIds: "",
    reuseS3EndpointId: routing[0] ?? "",
  };
}

// The S3 gateway endpoint policy, judged by one function over one list, so the policy the template ships
// (src/install/s3-endpoint-policy.ts builds it from the same list), the one a check accepts and the one a remediation
// prints cannot drift apart.
//
// A policy pinned to the organisation (aws:PrincipalOrgID, aws:ResourceOrgID) denies every bucket it does not own, but
// ECR image layers, the Amazon Linux repositories and the SSM and CloudWatch agents all come from AWS-owned buckets, so
// a pin with no exception breaks every uncached image pull. AWS's data-perimeter reference
// (aws-samples/data-perimeter-policy-examples, vpc_endpoint_policies/s3_endpoint_policy.json,
// AllowRequestsToAWSOwnedResources) carries one unconditioned statement for these buckets: the requests are presigned
// by the service or anonymous, so there is no principal or resource-owner key to pin on. The list is the subset a node
// uses, spelled per region, never wildcarded across regions; s3:ListBucket is left out, since no client lists one.

export const AWS_OWNED_SID = "AllowAWSOwnedRegionalBuckets";
export const AWS_OWNED_ACTION = "s3:GetObject";

export const AWS_OWNED_BUCKET_PATHS = [
  // ECR image layers.
  "prod-{region}-starport-layer-bucket/*",
  // Amazon Linux 2023 and Amazon Linux 2 package repositories.
  "al2023-repos-{region}-de612dc2/*",
  "amazonlinux-2-repos-{region}/*",
  "amazonlinux.{region}.amazonaws.com/*",
  "packages.{region}.amazonaws.com/*",
  "repo.{region}.amazonaws.com/*",
  // Systems Manager: the agent, its packages and documents, and patching.
  "aws-ssm-{region}/*",
  "amazon-ssm-{region}/*",
  "amazon-ssm-packages-{region}/*",
  "{region}-birdwatcher-prod/*",
  "aws-ssm-distributor-file-{region}/*",
  "aws-ssm-document-attachments-{region}/*",
  "patch-baseline-snapshot-{region}/*",
  // The CloudWatch agent.
  "amazoncloudwatch-agent-{region}/*",
] as const;

export function awsOwnedBucketArns(partition: string, region: string): string[] {
  return AWS_OWNED_BUCKET_PATHS.map((p) => `arn:${partition}:s3:::${p.replaceAll("{region}", region)}`);
}

export type EndpointPin = { orgId: string } | { accounts: readonly string[] };

/**
 * Every role Warden's stacks create, by ARN pattern. A role named outside these is not limited by the endpoint, so
 * every name a Warden role can carry must be here.
 */
export function wardenRoleArnPatterns(partition: string, spokeRoleName: string): string[] {
  const role = (tail: string) => `arn:${partition}:iam::*:role/${tail}`;
  return [role("Wardensec-*"), role("wardensec-*"), role("wardensec/*"), role(spokeRoleName)];
}

const ORG_ID = /^o-[a-z0-9]{10,32}$/;
const ACCOUNT_ID = /^[0-9]{12}$/;
export const DEFAULT_SPOKE_ROLE_NAME = "Wardensec-Spoke-ReadOnly";

/**
 * The pin and the excluded spoke role an S3 endpoint policy is judged against, from the hub stack's parameters: the
 * organisation, or with OrgId empty this account and the Witness account. Null pin when OrgId is not an org id.
 */
export function hubEndpointJudgement(
  parameters: Readonly<Record<string, string>>,
  account: string,
): { pin: EndpointPin | null; spokeRoleName: string } {
  const spokeRoleName = (parameters.SpokeRoleName ?? "").trim() || DEFAULT_SPOKE_ROLE_NAME;
  const orgId = (parameters.OrgId ?? "").trim();
  if (orgId === "") {
    const witness = (parameters.WitnessAccountId ?? "").trim();
    return { pin: { accounts: [account, ...(ACCOUNT_ID.test(witness) ? [witness] : [])] }, spokeRoleName };
  }
  return { pin: ORG_ID.test(orgId) ? { orgId } : null, spokeRoleName };
}

export type PolicyVerdict =
  | { pinned: true }
  | { pinned: false; why: "unreadable" | "unpinned" | "no_exception" | "no_estate_callers" };

const strings = (v: unknown): string[] | null => {
  if (typeof v === "string") return [v];
  if (Array.isArray(v) && v.every((x) => typeof x === "string")) return v as string[];
  return null;
};

const anyone = (p: unknown): boolean =>
  p === "*" ||
  (typeof p === "object" &&
    p !== null &&
    Object.keys(p).length === 1 &&
    strings((p as { AWS?: unknown }).AWS)?.join() === "*");

const sameSet = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && [...a].sort().join("\n") === [...b].sort().join("\n");

// The pin a statement's StringEquals carries for one pair of keys, case-insensitively as IAM reads condition keys.
// `extra` names the one other operator the estate-callers statement may carry beside it.
function pinned(
  condition: unknown,
  keys: { org: string; account: string },
  pin: EndpointPin,
  extra: string | null = null,
): boolean {
  if (typeof condition !== "object" || condition === null) return false;
  const ops = Object.keys(condition)
    .filter((o) => o !== extra)
    .sort();
  if (ops.length !== 1 || ops[0] !== "StringEquals") return false;
  const equals = (condition as { StringEquals: unknown }).StringEquals;
  if (typeof equals !== "object" || equals === null) return false;
  const lower = Object.fromEntries(Object.entries(equals).map(([k, v]) => [k.toLowerCase(), strings(v)]));
  if ("orgId" in pin) return sameSet(lower[keys.org.toLowerCase()] ?? [], [pin.orgId]);
  const named = lower[keys.account.toLowerCase()] ?? null;
  return named !== null && named.length > 0 && named.every((a) => pin.accounts.includes(a));
}

const PRINCIPAL_KEYS = { org: "aws:PrincipalOrgID", account: "aws:PrincipalAccount" };
const RESOURCE_KEYS = { org: "aws:ResourceOrgID", account: "aws:ResourceAccount" };

// The ArnNotLike must exclude exactly Warden's roles: one missing would let that role reach any bucket through the
// endpoint.
function excludesWarden(condition: unknown, expected: readonly string[]): boolean {
  const c = condition as Record<string, unknown>;
  const ops = Object.keys(c);
  if (ops.length !== 2 || !ops.includes("StringEquals") || !ops.includes("ArnNotLike")) return false;
  const not = c.ArnNotLike;
  if (typeof not !== "object" || not === null) return false;
  const entries = Object.entries(not);
  if (entries.length !== 1 || entries[0]?.[0].toLowerCase() !== "aws:principalarn") return false;
  const arns = strings(entries[0]?.[1]);
  return arns !== null && sameSet(arns, expected);
}

/**
 * Whether an S3 gateway endpoint policy is in the one accepted form: every Allow pinned to the estate on the caller and
 * (except ListAllMyBuckets, which names no resource owner, and the estate-callers statement) on the bucket, plus exactly
 * this region's AWS-owned exception. A Deny only narrows. Without the exception image pulls break; without the
 * estate-callers statement every other workload the endpoint routes is narrowed.
 */
export function judgeS3EndpointPolicy(
  text: string | undefined,
  pin: EndpointPin,
  partition: string,
  region: string,
  spokeRoleName: string,
): PolicyVerdict {
  // No policy document is the default full-access policy.
  if (text === undefined || text === "") return { pinned: false, why: "unpinned" };
  let json: unknown;
  try {
    json = parseUnknown(text);
  } catch {
    return { pinned: false, why: "unreadable" };
  }
  const raw = (json as { Statement?: unknown } | null)?.Statement;
  const statements = Array.isArray(raw) ? raw : raw === undefined ? [] : [raw];
  const expected = awsOwnedBucketArns(partition, region);
  const wardensec = wardenRoleArnPatterns(partition, spokeRoleName);
  let exception = false;
  let broad = false;
  let callers = false;
  for (const s of statements) {
    if (typeof s !== "object" || s === null) return { pinned: false, why: "unreadable" };
    const st = s as Record<string, unknown>;
    if (st.Effect === "Deny") continue;
    if (st.Effect !== "Allow") return { pinned: false, why: "unreadable" };
    // A negated element widens in ways no pin below can bound.
    if ("NotAction" in st || "NotResource" in st || "NotPrincipal" in st) return { pinned: false, why: "unpinned" };
    const actions = strings(st.Action);
    const resources = strings(st.Resource);
    if (actions === null || resources === null) return { pinned: false, why: "unreadable" };
    if (st.Condition === undefined) {
      const isException =
        anyone(st.Principal) &&
        actions.length === 1 &&
        actions[0]?.toLowerCase() === AWS_OWNED_ACTION.toLowerCase() &&
        sameSet(resources, expected);
      if (!isException) return { pinned: false, why: "unpinned" };
      exception = true;
      continue;
    }
    if (typeof st.Condition === "object" && st.Condition !== null && "ArnNotLike" in st.Condition) {
      if (!excludesWarden(st.Condition, wardensec) || !pinned(st.Condition, PRINCIPAL_KEYS, pin, "ArnNotLike"))
        return { pinned: false, why: "unpinned" };
      callers = true;
      continue;
    }
    if (!pinned(st.Condition, PRINCIPAL_KEYS, pin)) return { pinned: false, why: "unpinned" };
    const listOnly = actions.length === 1 && actions[0]?.toLowerCase() === "s3:listallmybuckets";
    if (!listOnly) {
      if (!pinned(st.Condition, RESOURCE_KEYS, pin)) return { pinned: false, why: "unpinned" };
      broad = true;
    }
  }
  if (!broad) return { pinned: false, why: "unpinned" };
  if (!exception) return { pinned: false, why: "no_exception" };
  if (!callers) return { pinned: false, why: "no_estate_callers" };
  return { pinned: true };
}
