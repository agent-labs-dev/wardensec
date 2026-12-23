import type { ProofOrderView } from "../../authority/kernel/kinds/proof.js";
import { checkPartition } from "../anchor-names.js";
import { eventDataStoreName } from "../lake.js";
import { bornArns, createdArns, type EventDataStore, type ListerInput } from "../lister.js";
import { checkAccount, checkRegion, checkRun, PROOF_PATH, ProofRenderError, RUN_TAG } from "../names.js";

// The lister's estate reads: what a run left, in every account and Region of its signed order and every cluster it
// names. The inventory is a union (tagged, under the proof path, named by a proof principal's create row, labelled),
// so nothing the run made is missed. Every port here is a read, and no model reads any of it.

/** What one run's reads cover: the signed order's scope and the instant its window opened. */
export interface RunScope {
  readonly run: string;
  readonly partition?: string;
  readonly accounts: readonly string[];
  readonly regions: readonly string[];
  readonly clusters: readonly string[];
  /** The order's not_before: nothing the run made is older. */
  readonly not_before: string;
}

export interface TaggedArn {
  readonly arn: string;
  readonly run_tag: string | null;
}

export interface StoreRead extends EventDataStore {
  readonly run_tag: string | null;
}

/** A Kubernetes object, by where it is and its labels. `namespace` is null for a cluster-scoped object. */
export interface KubeRef {
  readonly cluster: string;
  readonly kind: string;
  readonly namespace: string | null;
  readonly name: string;
  readonly labels: Readonly<Record<string, string>>;
}

export interface Described {
  readonly exists: boolean;
  /** When AWS says the resource was made; null when AWS keeps no creation time for its kind. */
  readonly created_at: string | null;
}

/** The estate reads, each in one account (and Region), through the run's read path. Nothing here writes. */
export interface InventoryReads {
  /**
   * tag:GetResources with TagFilters `wardensec-proof=<run>` in one account and Region: the ARNs of resources that
   * still exist (a stopped ECS task does not).
   */
  tagged(account: string, region: string, run: string): Promise<readonly string[]>;
  /** iam:ListRoles and iam:ListUsers with PathPrefix /wardensec-proof/, each with its run tag (ListRoleTags/ListUserTags). */
  principals(account: string): Promise<readonly TaggedArn[]>;
  /** iam:ListOpenIDConnectProviders, each with its run tag (ListOpenIDConnectProviderTags). */
  oidcProviders(account: string): Promise<readonly TaggedArn[]>;
  /** cloudtrail:ListEventDataStores in one account and Region, each with its status and run tag. */
  stores(account: string, region: string): Promise<readonly StoreRead[]>;
  /** The run's CloudTrail rows: the Lake store's saved results, or the trail in the fallback. */
  rows(scope: RunScope): Promise<readonly unknown[]>;
  /** Whether a resource still exists and when it was made: the service's own Describe/Get/Head of that one ARN. */
  describe(arn: string): Promise<Described>;
  /** Every object in one cluster labelled `wardensec-proof=<run>` (a label selector list). */
  labelled(cluster: string, run: string): Promise<readonly KubeRef[]>;
}

export interface RunEstate {
  readonly scope: RunScope;
  readonly partition: string;
  /** Resources tagged with the run (the Tagging API, and the OIDC providers that carry the tag), sorted. */
  readonly tagged: readonly string[];
  /** Every IAM principal under the proof path, any run's: the lister and teardown pick out this run's own. */
  readonly principals: readonly TaggedArn[];
  /** The run's own event data stores: named for it or tagged with it. */
  readonly stores: readonly StoreRead[];
  readonly rows: readonly unknown[];
  /** Of the ARNs a proof principal's create named, those that still exist. */
  readonly survivors: ReadonlySet<string>;
  /** Of the ARNs a proof principal's create brought into being (lister.ts bornArns), those that still exist. */
  readonly made: ReadonlySet<string>;
  /** Of `made`, those AWS says were made inside the run's window: the only create-row resources teardown deletes. */
  readonly born: ReadonlySet<string>;
  /** Every described ARN's creation time (null: AWS keeps none for its kind). */
  readonly created_at: ReadonlyMap<string, string | null>;
  readonly k8s: readonly KubeRef[];
}

const CLUSTER_ARN = /^arn:aws(-cn|-us-gov)?:eks:[a-z0-9-]+:\d{12}:cluster\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/;

function checkScope(s: RunScope): RunScope {
  checkRun(s.run);
  s.accounts.forEach(checkAccount);
  s.regions.forEach(checkRegion);
  for (const c of s.clusters) if (!CLUSTER_ARN.test(c)) throw new ProofRenderError(`"${c}" is not an EKS cluster ARN`);
  if (Number.isNaN(Date.parse(s.not_before)))
    throw new ProofRenderError(`not_before "${s.not_before}" is not an instant`);
  return s;
}

/** The scope of an applied order: what its teardown and lister read. */
export function scopeOfOrder(o: ProofOrderView): RunScope {
  const { run_id, scope, not_before } = o.order;
  return {
    run: run_id,
    accounts: [...scope.accounts],
    regions: [...scope.regions],
    clusters: [...scope.clusters],
    not_before,
  };
}

const sorted = (xs: Iterable<string>): string[] => [...new Set(xs)].sort();

/** Read what the run left in every account, Region and cluster of its scope. */
export async function readEstate(reads: InventoryReads, scope: RunScope): Promise<RunEstate> {
  const s = checkScope(scope);
  // The tagged set and every create row's ARN are described: a tag can be put on something the run never made.
  const partition = checkPartition(s.partition ?? "aws");
  const tagged: string[] = [];
  const principals: TaggedArn[] = [];
  const stores: StoreRead[] = [];
  const name = eventDataStoreName(s.run);
  for (const account of s.accounts) {
    principals.push(...(await reads.principals(account)).filter((p) => p.arn.includes(`${PROOF_PATH}`)));
    for (const p of await reads.oidcProviders(account)) if (p.run_tag === s.run) tagged.push(p.arn);
    for (const region of s.regions) {
      tagged.push(...(await reads.tagged(account, region, s.run)));
      for (const st of await reads.stores(account, region))
        if (st.name === name || st.run_tag === s.run) stores.push(st);
    }
  }
  const rows = await reads.rows(s);
  const created = createdArns(s.run, rows, partition);
  const births = new Set(bornArns(s.run, rows, partition));
  const createdAt = new Map<string, string | null>();
  const survivors = new Set<string>();
  const made = new Set<string>();
  const born = new Set<string>();
  const start = Date.parse(s.not_before);
  for (const arn of sorted([...created, ...tagged])) {
    const d = await reads.describe(arn);
    if (!d.exists) continue;
    createdAt.set(arn, d.created_at);
    if (created.includes(arn)) survivors.add(arn);
    if (!births.has(arn)) continue;
    made.add(arn);
    if (d.created_at !== null && Date.parse(d.created_at) >= start) born.add(arn);
  }
  const k8s: KubeRef[] = [];
  for (const cluster of s.clusters)
    for (const o of await reads.labelled(cluster, s.run))
      if (o.cluster === cluster && o.labels[RUN_TAG] === s.run) k8s.push(o);
  const uniqStores = [...new Map(stores.map((x) => [x.arn, x])).values()].sort((a, b) => (a.arn < b.arn ? -1 : 1));
  return {
    scope: s,
    partition,
    tagged: sorted(tagged),
    principals: [...new Map(principals.map((p) => [p.arn, p])).values()].sort((a, b) => (a.arn < b.arn ? -1 : 1)),
    stores: uniqStores,
    rows,
    survivors,
    made,
    born,
    created_at: createdAt,
    k8s: k8s.sort((a, b) => (kubeLine(a) < kubeLine(b) ? -1 : 1)),
  };
}

/** An object as the lister prints it: `cluster kind namespace/name`, or `cluster kind name` when cluster-scoped. */
export const kubeLine = (o: Pick<KubeRef, "cluster" | "kind" | "namespace" | "name">): string =>
  `${o.cluster} ${o.kind} ${o.namespace === null ? "" : `${o.namespace}/`}${o.name}`;

/** The lister's input from the estate. */
export function listerInput(e: RunEstate): Omit<ListerInput, "run"> {
  return {
    partition: e.partition,
    tagged: e.tagged,
    principals: e.principals.map((p) => p.arn),
    rows: e.rows,
    survivors: e.survivors,
    stores: e.stores.map(({ arn, name, status }) => ({ arn, name, status })),
    k8s: e.k8s.map(kubeLine),
  };
}

/** The `down` verb's inventory: the lister's input, read in the order's own scope. */
export function orderInventory(reads: InventoryReads): (o: ProofOrderView) => Promise<Omit<ListerInput, "run">> {
  return async (o) => listerInput(await readEstate(reads, scopeOfOrder(o)));
}
