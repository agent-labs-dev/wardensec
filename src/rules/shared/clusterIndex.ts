import {
  CLUSTER_ATTRIBUTION_BASES,
  type ClusterAttribution,
  type ClusterAttributionBasis,
  type ClusterName,
  type ClusterRef,
  type CollectorId,
  clusterBasisAttested,
  clusterScopeKey,
  type Eid,
  EVIDENCE_KINDS,
  type EvidenceKind,
  type EvidenceRecord,
  type KeyedHash,
  KIND_COLLECTOR,
} from "../../model/index.js";

// One snapshot's answer to "which cluster is this record about?", and its mirror, "what does this run hold about that
// cluster?" — the join the console needs to show a cluster whole and a rule needs to name the cluster a node or a
// GuardDuty detection belongs to (FindingSpec.cluster).

export type ClusterAttributionSource = "declared" | "joined";

// "<account>/<region>/<name>" — the identity of a cluster everywhere in this file.
export type ClusterScope = string;

export function scopeOfCluster(c: Pick<ClusterRef, "account" | "region" | "name">): ClusterScope {
  return clusterScopeKey(c);
}

export interface AttributedCluster extends ClusterAttribution {
  // The scope the record was attributed to, and its parts: the name alone does not identify a cluster.
  scope: ClusterScope;
  account: string;
  region: string;
  source: ClusterAttributionSource;
  attested: boolean;
}

// One record, two clusters, nothing in the evidence to separate them: reported rather than resolved.
export interface ClusterAttributionConflict {
  eid: Eid;
  kind: EvidenceKind;
  // Sorted, always two or more.
  clusters: ClusterName[];
  bases: ClusterAttributionBasis[];
}

// The attested answer stood, and something the estate writes disagreed with it: a stale `kubernetes.io/cluster` tag, a
// group left attached after a migration, or a label that was never true.
export interface ClusterAttributionContest {
  eid: Eid;
  kind: EvidenceKind;
  cluster: ClusterName;
  basis: ClusterAttributionBasis;
  // Sorted; the clusters the estate-written bases named instead.
  claimed: ClusterName[];
  claimed_bases: ClusterAttributionBasis[];
}

// What an AWS-side read can see of an in-cluster object.
export const CLUSTER_SHADOW_SUBJECTS = ["node", "control_plane_network", "control_plane", "threat"] as const;
export type ClusterShadowSubject = (typeof CLUSTER_SHADOW_SUBJECTS)[number];

export const CLUSTER_SHADOW_KINDS: Readonly<Record<ClusterShadowSubject, readonly EvidenceKind[]>> = {
  node: ["ec2.instance"],
  control_plane_network: ["ec2.eni"],
  control_plane: ["eks.cluster", "eks.nodegroup", "eks.addon", "eks.access_entry", "eks.pod_identity_assoc"],
  threat: ["guardduty.finding"],
};

export const CLUSTER_SHADOW_COLLECTORS: Readonly<Record<ClusterShadowSubject, CollectorId>> = {
  node: "ec2",
  control_plane_network: "ec2",
  control_plane: "eks",
  threat: "guardduty",
};

export type ClusterShadowStatus = "observed" | "no_records" | "collector_not_landed";

export interface ClusterShadow {
  subject: ClusterShadowSubject;
  collector: CollectorId;
  status: ClusterShadowStatus;
  records: number;
}

export interface ClusterView {
  cluster: ClusterRef;
  // Records attributed to this cluster, and how many of them rest on a basis AWS itself wrote.
  records: number;
  attested: number;
  by_kind: Readonly<Partial<Record<EvidenceKind, number>>>;
  by_basis: Readonly<Partial<Record<ClusterAttributionBasis, number>>>;
  shadows: readonly ClusterShadow[];
}

export interface ClusterIndexInput {
  records: readonly EvidenceRecord[];
  // The run's discovered clusters (Coverage.clusters / ScopePlan.clusters): the denominator, never a filter written by
  // hand. A cluster missing from this list cannot be attributed to, whatever a record claims.
  clusters: readonly ClusterRef[];
}

export interface ClusterIndex {
  readonly clusters: readonly ClusterRef[];
  readonly conflicts: readonly ClusterAttributionConflict[];
  readonly contested: readonly ClusterAttributionContest[];
  // Records of an attributable kind that named no cluster. Not a coverage gap on its own — an EC2 instance that belongs
  // to no cluster is simply an instance — but the count is what lets a consumer say how much is unplaced instead of
  // implying the attributed set is everything.
  readonly unattributed: Readonly<Partial<Record<EvidenceKind, number>>>;
  clusterOf(eid: Eid): AttributedCluster | undefined;
  // Asked with the cluster's full scope — a `ClusterRef` (or anything carrying account, region and name), never a bare
  // name.
  eidsFor(cluster: Pick<ClusterRef, "account" | "region" | "name">): readonly Eid[];
  viewOf(cluster: Pick<ClusterRef, "account" | "region" | "name">): ClusterView | undefined;
  views(): readonly ClusterView[];
}

// Kinds that can belong to a cluster at all; everything else is out of scope, not unattributed.
export const CLUSTER_ATTRIBUTABLE_KINDS: ReadonlySet<EvidenceKind> = new Set<EvidenceKind>([
  ...EVIDENCE_KINDS.filter((k) => k.startsWith("k8s.")),
  ...Object.values(CLUSTER_SHADOW_KINDS).flat(),
]);

const BASIS_RANK = new Map<ClusterAttributionBasis, number>(CLUSTER_ATTRIBUTION_BASES.map((b, i) => [b, i]));

function rankOf(basis: ClusterAttributionBasis): number {
  return BASIS_RANK.get(basis) ?? CLUSTER_ATTRIBUTION_BASES.length;
}

interface Candidate {
  scope: ClusterScope;
  cluster: ClusterName;
  basis: ClusterAttributionBasis;
  source: ClusterAttributionSource;
}

// Every keyed hash a material subtree holds under `key`.
function keyedHashesAt(value: unknown, key: string, out: KeyedHash[] = []): KeyedHash[] {
  if (Array.isArray(value)) {
    for (const v of value) keyedHashesAt(v, key, out);
    return out;
  }
  if (typeof value !== "object" || value === null) return out;
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (k !== key) {
      keyedHashesAt(v, key, out);
      continue;
    }
    if (typeof v === "string") out.push(v);
    else if (Array.isArray(v)) for (const item of v) if (typeof item === "string") out.push(item);
  }
  return out;
}

function securityGroupHashes(record: EvidenceRecord): KeyedHash[] {
  if (record.kind === "ec2.instance") return keyedHashesAt(record.material.SecurityGroups, "GroupId_h");
  if (record.kind === "ec2.eni") return keyedHashesAt(record.material.Groups, "GroupId_h");
  return [];
}

function launchTemplateHash(record: EvidenceRecord): KeyedHash | undefined {
  const [first] = keyedHashesAt(record.material.LaunchTemplate, "LaunchTemplateId_h");
  return first;
}

function nodegroupLaunchTemplateHash(record: EvidenceRecord): KeyedHash | undefined {
  const [first] = keyedHashesAt(record.material.launchTemplate, "id_h");
  return first;
}

// A hash that maps to exactly one cluster is a join; one that maps to two is shared infrastructure and joins nothing.
// Built once, read many times, and never resolved by "first wins".
function uniqueOwner(pairs: readonly (readonly [KeyedHash, ClusterScope])[]): Map<KeyedHash, ClusterScope> {
  const seen = new Map<KeyedHash, Set<ClusterScope>>();
  for (const [hash, scope] of pairs) {
    const at = seen.get(hash) ?? new Set<ClusterScope>();
    at.add(scope);
    seen.set(hash, at);
  }
  const out = new Map<KeyedHash, ClusterScope>();
  for (const [hash, scopes] of seen) {
    const [only] = scopes;
    if (scopes.size === 1 && only !== undefined) out.set(hash, only);
  }
  return out;
}

// The cluster's own security groups, as the EKS API reported them: the EKS-created cluster SG and any the cluster was
// configured with.
function clusterSecurityGroups(record: EvidenceRecord, scope: ClusterScope): (readonly [KeyedHash, ClusterScope])[] {
  const config = record.material.resourcesVpcConfig;
  if (typeof config !== "object" || config === null) return [];
  const hashes = [...keyedHashesAt(config, "clusterSecurityGroupId_h"), ...keyedHashesAt(config, "securityGroupIds_h")];
  return hashes.map((h) => [h, scope] as const);
}

export function buildClusterIndex(input: ClusterIndexInput): ClusterIndex {
  const known = new Map<ClusterScope, ClusterRef>();
  for (const c of input.clusters) {
    const scope = scopeOfCluster(c);
    if (!known.has(scope)) known.set(scope, c);
  }
  // A name the record claims, resolved inside the record's OWN account and region. A cluster in another account — or
  // another region of the same account — is a different cluster, and a record from one never resolves to the other.
  const at = (r: EvidenceRecord, name: ClusterName | undefined): ClusterScope | undefined => {
    if (name === undefined) return undefined;
    const scope = `${r.source.account}/${r.source.region}/${name}`;
    return known.has(scope) ? scope : undefined;
  };

  const declared = new Map<Eid, Candidate[]>();
  const add = (eid: Eid, candidate: Candidate): void => {
    declared.set(eid, [...(declared.get(eid) ?? []), candidate]);
  };

  const nodegroupOwners: (readonly [KeyedHash, ClusterScope])[] = [];
  const securityGroupOwners: (readonly [KeyedHash, ClusterScope])[] = [];

  for (const r of input.records) {
    // An inside read is the strongest statement there is about which cluster a record is about, and it is already on
    // the record: source.cluster is the scope the k8s collector read (never re-derived, never re-keyed here).
    const inside = at(r, r.source.cluster);
    if (inside !== undefined && r.source.cluster !== undefined) {
      add(r.eid, { scope: inside, cluster: r.source.cluster, basis: "in_cluster_read", source: "declared" });
    }
    const boundary = r.cluster_attribution;
    const boundaryScope = at(r, boundary?.cluster);
    if (boundary !== undefined && boundaryScope !== undefined) {
      add(r.eid, { scope: boundaryScope, cluster: boundary.cluster, basis: boundary.basis, source: "declared" });
    }
    // The two join tables, built from what the EKS API vouched for.
    if (boundary === undefined || boundaryScope === undefined) continue;
    if (r.kind === "eks.nodegroup") {
      const lt = nodegroupLaunchTemplateHash(r);
      if (lt !== undefined) nodegroupOwners.push([lt, boundaryScope]);
    }
    if (r.kind === "eks.cluster") securityGroupOwners.push(...clusterSecurityGroups(r, boundaryScope));
  }

  const byLaunchTemplate = uniqueOwner(nodegroupOwners);
  const bySecurityGroup = uniqueOwner(securityGroupOwners);

  const candidates = new Map<Eid, Candidate[]>(declared);
  const join = (eid: Eid, candidate: Candidate): void => {
    candidates.set(eid, [...(candidates.get(eid) ?? []), candidate]);
  };
  // A joined owner is accepted only when it is in the record's own account and region: the join tables are keyed by a
  // hash, and a hash is unique, but the rule that a record never attributes outside its own scope holds here too rather
  // than by luck.
  const nameOf = (scope: ClusterScope): ClusterName => (known.get(scope)?.name ?? "") as ClusterName;
  const ownScope = (r: EvidenceRecord, scope: ClusterScope | undefined): ClusterScope | undefined =>
    scope?.startsWith(`${r.source.account}/${r.source.region}/`) === true ? scope : undefined;
  for (const r of input.records) {
    if (r.kind === "ec2.instance") {
      const lt = launchTemplateHash(r);
      const owner = ownScope(r, lt === undefined ? undefined : byLaunchTemplate.get(lt));
      if (owner !== undefined)
        join(r.eid, { scope: owner, cluster: nameOf(owner), basis: "nodegroup", source: "joined" });
    }
    if (r.kind === "ec2.instance" || r.kind === "ec2.eni") {
      const owners = new Set<ClusterScope>();
      for (const h of securityGroupHashes(r)) {
        const owner = ownScope(r, bySecurityGroup.get(h));
        if (owner !== undefined) owners.add(owner);
      }
      // Two clusters' groups on one interface joins nothing: it is not this file's place to pick.
      const [only] = owners;
      if (owners.size === 1 && only !== undefined)
        join(r.eid, { scope: only, cluster: nameOf(only), basis: "security_group", source: "joined" });
    }
  }

  const byEid = new Map<Eid, AttributedCluster>();
  const conflicts: ClusterAttributionConflict[] = [];
  const contested: ClusterAttributionContest[] = [];
  const kinds = new Map<Eid, EvidenceKind>(input.records.map((r) => [r.eid, r.kind]));
  for (const [eid, list] of candidates) {
    const kind = kinds.get(eid);
    if (kind === undefined) continue;
    // Attested bases decide alone whenever one of them speaks; the estate-written ones are only ever consulted in their
    // absence, so a tag can never outvote what the control plane said.
    const attested = list.filter((c) => clusterBasisAttested(c.basis));
    const pool = attested.length > 0 ? attested : list;
    // Compared by scope, printed by name: every candidate for one record comes from that record's own account and
    // region, so two scopes differ here exactly when two names do.
    const scopes = [...new Set(pool.map((c) => c.scope))];
    const clusters = [...new Set(pool.map((c) => c.cluster))].sort();
    if (scopes.length > 1) {
      conflicts.push({
        eid,
        kind,
        clusters,
        bases: [...new Set(pool.map((c) => c.basis))].sort((a, b) => rankOf(a) - rankOf(b)),
      });
      continue;
    }
    const best = [...pool].sort((a, b) => rankOf(a.basis) - rankOf(b.basis))[0];
    if (best === undefined) continue;
    const ref = known.get(best.scope);
    if (ref === undefined) continue;
    byEid.set(eid, {
      cluster: best.cluster,
      scope: best.scope,
      account: ref.account,
      region: ref.region,
      basis: best.basis,
      source: best.source,
      attested: clusterBasisAttested(best.basis),
    });
    const overruled = list.filter((c) => !clusterBasisAttested(c.basis) && c.scope !== best.scope);
    if (attested.length > 0 && overruled.length > 0) {
      contested.push({
        eid,
        kind,
        cluster: best.cluster,
        basis: best.basis,
        claimed: [...new Set(overruled.map((c) => c.cluster))].sort(),
        claimed_bases: [...new Set(overruled.map((c) => c.basis))].sort((a, b) => rankOf(a) - rankOf(b)),
      });
    }
  }
  const byEidOrder = (a: { eid: Eid }, b: { eid: Eid }): number => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0);
  conflicts.sort(byEidOrder);
  contested.sort(byEidOrder);

  const eidsByCluster = new Map<ClusterScope, Eid[]>();
  const viewsByCluster = new Map<ClusterScope, ClusterView>();
  for (const [scope, ref] of known) {
    eidsByCluster.set(scope, []);
    viewsByCluster.set(scope, {
      cluster: ref,
      records: 0,
      attested: 0,
      by_kind: {},
      by_basis: {},
      shadows: [],
    });
  }

  const unattributed: Partial<Record<EvidenceKind, number>> = {};
  for (const r of input.records) {
    const hit = byEid.get(r.eid);
    if (hit === undefined) {
      if (CLUSTER_ATTRIBUTABLE_KINDS.has(r.kind)) unattributed[r.kind] = (unattributed[r.kind] ?? 0) + 1;
      continue;
    }
    eidsByCluster.get(hit.scope)?.push(r.eid);
    const view = viewsByCluster.get(hit.scope);
    if (view === undefined) continue;
    const by_kind = view.by_kind as Partial<Record<EvidenceKind, number>>;
    const by_basis = view.by_basis as Partial<Record<ClusterAttributionBasis, number>>;
    by_kind[r.kind] = (by_kind[r.kind] ?? 0) + 1;
    by_basis[hit.basis] = (by_basis[hit.basis] ?? 0) + 1;
    viewsByCluster.set(hit.scope, {
      ...view,
      records: view.records + 1,
      attested: view.attested + (hit.attested ? 1 : 0),
      by_kind,
      by_basis,
    });
  }

  for (const [scope, view] of viewsByCluster) {
    viewsByCluster.set(scope, { ...view, shadows: shadowsOf(view.by_kind) });
  }

  const order = [...known.keys()];
  return {
    clusters: [...known.values()],
    conflicts,
    contested,
    unattributed,
    clusterOf: (eid) => byEid.get(eid),
    eidsFor: (cluster) => eidsByCluster.get(scopeOfCluster(cluster)) ?? [],
    viewOf: (cluster) => viewsByCluster.get(scopeOfCluster(cluster)),
    views: () => order.map((k) => viewsByCluster.get(k)).filter((v): v is ClusterView => v !== undefined),
  };
}

// Whether a shadow's collector has landed any evidence kind at all: KIND_COLLECTOR is the register, so a declared
// collector with no kinds reads as unread rather than as an empty estate.
export function shadowLanded(subject: ClusterShadowSubject): boolean {
  const collector = CLUSTER_SHADOW_COLLECTORS[subject];
  return CLUSTER_SHADOW_KINDS[subject].some((k) => KIND_COLLECTOR[k] === collector);
}

function shadowsOf(byKind: Readonly<Partial<Record<EvidenceKind, number>>>): ClusterShadow[] {
  return CLUSTER_SHADOW_SUBJECTS.map((subject) => {
    const records = CLUSTER_SHADOW_KINDS[subject].reduce((n, k) => n + (byKind[k] ?? 0), 0);
    const status: ClusterShadowStatus = !shadowLanded(subject)
      ? "collector_not_landed"
      : records > 0
        ? "observed"
        : "no_records";
    return { subject, collector: CLUSTER_SHADOW_COLLECTORS[subject], status, records };
  });
}
