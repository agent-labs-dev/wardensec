import type { ClusterAttribution, ClusterAttributionBasis, ClusterName, EvidenceKind } from "../model/index.js";
import type { Tag } from "./assets.js";

// Stage 3 boundary attribution (stage 3): which cluster the item in hand is ABOUT, read off fields the item already
// carries.

// EKS writes `<cluster>` into the control-plane ENI description; the prefix is the colour, RequesterManaged is the fact
// behind it (collectors/aws/ec2.ts eniPinRole: any principal holding ec2:CreateNetworkInterface can write the
// description, none can make AWS say it created the interface).
export const CONTROL_PLANE_ENI_PREFIX = "Amazon EKS ";

// The estate's own node tags.
const CLUSTER_TAG_PREFIX = "kubernetes.io/cluster/";
const CLUSTER_TAG_OWNED = "owned";
const EKS_CLUSTER_NAME_TAG = "eks:cluster-name";

// Kinds whose raw item the EKS control plane stamps with the cluster it belongs to.
const EKS_API_CLUSTER_NAME_KINDS: ReadonlySet<EvidenceKind> = new Set<EvidenceKind>([
  "eks.nodegroup",
  "eks.addon",
  "eks.access_entry",
  "eks.pod_identity_assoc",
]);

// Kinds the eks-audit collector writes with the cluster whose control-plane group they came from.
const CONTROL_PLANE_LOG_KINDS: ReadonlySet<EvidenceKind> = new Set<EvidenceKind>([
  "eksaudit.stream",
  "eksaudit.principal",
  "eksaudit.rbac_use",
  "eksaudit.rbac_write",
  "eksaudit.awsauth_write",
  "eksaudit.sensitive_verb",
  "eksaudit.anonymous",
  "eksaudit.legacy_token",
  "eksaudit.denied",
  "eksaudit.delete",
  "eksaudit.self_admission",
  "eksaudit.node_identity",
  "eksaudit.workload_write",
]);

// Every kind this boundary can attribute; the rest carry nothing and their absence is not a gap.
export const BOUNDARY_ATTRIBUTED_KINDS: ReadonlySet<EvidenceKind> = new Set<EvidenceKind>([
  "eks.cluster",
  ...EKS_API_CLUSTER_NAME_KINDS,
  ...CONTROL_PLANE_LOG_KINDS,
  "guardduty.finding",
  "ec2.eni",
  "ec2.instance",
]);

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

function at(raw: Record<string, unknown>, ...keys: string[]): unknown {
  let cur: unknown = raw;
  for (const k of keys) {
    if (!isObject(cur)) return undefined;
    cur = cur[k];
  }
  return cur;
}

interface Candidate {
  cluster: string;
  basis: ClusterAttributionBasis;
}

function candidate(cluster: string | undefined, basis: ClusterAttributionBasis): Candidate[] {
  return cluster === undefined ? [] : [{ cluster, basis }];
}

// The cluster names an ec2.instance's own tags claim.
function instanceTagCandidates(tags: readonly Tag[]): Candidate[] {
  const out: Candidate[] = [];
  for (const t of tags) {
    if (t.key.startsWith(CLUSTER_TAG_PREFIX) && t.value === CLUSTER_TAG_OWNED) {
      out.push(...candidate(str(t.key.slice(CLUSTER_TAG_PREFIX.length)), "cluster_tag"));
    } else if (t.key === EKS_CLUSTER_NAME_TAG) out.push(...candidate(str(t.value), "cluster_tag"));
  }
  return out;
}

function eniCandidates(raw: Record<string, unknown>): Candidate[] {
  if (raw.RequesterManaged !== true) return [];
  const description = str(raw.Description);
  if (description === undefined || !description.startsWith(CONTROL_PLANE_ENI_PREFIX)) return [];
  return candidate(str(description.slice(CONTROL_PLANE_ENI_PREFIX.length)), "control_plane_eni");
}

function candidatesFor(kind: EvidenceKind, raw: Record<string, unknown>, tags: readonly Tag[]): Candidate[] {
  if (kind === "eks.cluster") return candidate(str(raw.name), "eks_api");
  if (EKS_API_CLUSTER_NAME_KINDS.has(kind)) return candidate(str(raw.clusterName), "eks_api");
  if (CONTROL_PLANE_LOG_KINDS.has(kind)) return candidate(str(raw.clusterName), "control_plane_log");
  // GuardDuty's own account of which EKS cluster the finding is about; the collector carries the name and nothing else
  // out of EksClusterDetails (collectors/aws/guardduty.ts projectFinding).
  if (kind === "guardduty.finding") {
    return candidate(str(at(raw, "Resource", "EksClusterDetails", "Name")), "guardduty_resource");
  }
  if (kind === "ec2.eni") return eniCandidates(raw);
  if (kind === "ec2.instance") return instanceTagCandidates(tags);
  return [];
}

/** The cluster this item is about, or undefined. */
export function clusterAttributionOf(
  kind: EvidenceKind,
  raw: unknown,
  tags: readonly Tag[],
  clusters: readonly ClusterName[] | undefined,
): ClusterAttribution | undefined {
  if (clusters === undefined || clusters.length === 0 || !isObject(raw)) return undefined;
  const known = new Set<string>(clusters);
  const hits = candidatesFor(kind, raw, tags).filter((c) => known.has(c.cluster));
  if (hits.length === 0) return undefined;
  const first = hits[0] as Candidate;
  // One item, two clusters: the item does not decide, so neither does this.
  if (hits.some((c) => c.cluster !== first.cluster)) return undefined;
  return { cluster: first.cluster, basis: first.basis };
}
