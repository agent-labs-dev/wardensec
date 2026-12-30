import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { hasCloudFront, regionPartition } from "./artifacts.js";
import type { Reply, Scope } from "./contract.js";
import type { PostQuantumReads } from "./pq-reads.js";

// The worker's side of the boundary for `warden post-quantum`: every read is a frozen operation id, a Region of the
// run and the opaque handles the broker issued. Global reads run once, in the run's first Region; each explicit
// Region keeps its own scope and the broker's regional and aggregate budgets.

export interface BrokeredReader {
  read(
    operation: string,
    region: string,
    input: Readonly<Record<string, string>>,
    page: string | null,
  ): Promise<Reply<string, unknown>>;
}

type Operation = keyof PostQuantumReads & string;
type Row<Id extends Operation> = PostQuantumReads[Id]["projection"] extends readonly (infer Item)[]
  ? Item
  : PostQuantumReads[Id]["projection"];

export interface Gap {
  readonly operation: string;
  readonly region: string;
  readonly reason: string;
}

export interface Listing<Item> {
  readonly items: readonly Item[];
  readonly complete: boolean;
}

export const GLOBAL_OPERATIONS: ReadonlySet<string> = new Set([
  "pq.cloudfront.distributions",
  "pq.cloudfront.tenants",
  "pq.cloudfront.groups",
  "pq.cloudfront.distribution",
  "pq.cloudfront.origin-access-control",
  "pq.cloudfront.vpc-origin",
]);

export function runRegions(regions: readonly string[]): { primary: string; regions: readonly string[] } {
  const unique = [...new Set(regions)];
  const primary = unique[0];
  if (primary === undefined) throw new Error("REGION_MISSING");
  return { primary, regions: unique };
}

export class PostQuantumWalk {
  readonly gaps: Gap[] = [];
  readonly receipts = new Map<string, Reply<string, unknown>["receipt"]>();
  readonly skipped = new Map<string, number>();

  constructor(private readonly reader: BrokeredReader) {}

  // A budget refusal is already recorded in the ledger. Repeating the same
  // operation for every remaining input can exhaust the broker's refusal cap.
  private skip(operation: string, region: string): boolean {
    const key = `${operation} ${region}`;
    const count = this.skipped.get(key);
    if (count === undefined) return false;
    this.skipped.set(key, count + 1);
    return true;
  }

  private note(operation: string, region: string, reply: Reply<string, unknown>): void {
    const key = `${operation} ${region}`;
    this.receipts.set(key, reply.receipt);
    if (reply.kind === "refused" && reply.reason === "budget") this.skipped.set(key, 0);
    if (reply.kind === "refused") this.gaps.push({ operation, region, reason: `refused: ${reply.reason}` });
    else if (reply.kind === "failed") this.gaps.push({ operation, region, reason: reply.reason });
  }

  async pages<Id extends Operation>(
    operation: Id,
    region: string,
    input: Readonly<Record<string, string>>,
  ): Promise<Listing<Row<Id>>> {
    const items: Row<Id>[] = [];
    if (this.skip(operation, region)) return { items, complete: false };
    let page: string | null = null;
    for (;;) {
      const reply = await this.reader.read(operation, region, input, page);
      this.note(operation, region, reply);
      if (reply.kind === "absent") return { items, complete: true };
      if (reply.kind !== "completed") return { items, complete: false };
      items.push(...(reply.projection as readonly Row<Id>[]));
      if (reply.next === null) return { items, complete: true };
      page = reply.next;
    }
  }

  async one<Id extends Operation>(
    operation: Id,
    region: string,
    input: Readonly<Record<string, string>>,
  ): Promise<PostQuantumReads[Id]["projection"] | null> {
    if (this.skip(operation, region)) return null;
    const reply = await this.reader.read(operation, region, input, null);
    this.note(operation, region, reply);
    return reply.kind === "completed" ? (reply.projection as PostQuantumReads[Id]["projection"]) : null;
  }
}

const secure = (protocol: string) => protocol === "HTTPS" || protocol === "SSL";

async function loadBalancers(walk: PostQuantumWalk, region: string) {
  const listed = await walk.pages("pq.elbv2.load-balancers", region, {});
  const seenArn = new Set<string>();
  const policies = new Map<string, Row<"pq.elbv2.ssl-policies">[] | null>();
  const balancers = [];
  for (const balancer of listed.items) {
    if (seenArn.has(balancer.arn)) continue;
    seenArn.add(balancer.arn);
    const listeners = await walk.pages("pq.elbv2.listeners", region, { loadBalancer: balancer.loadBalancer });
    balancers.push({ ...balancer, listeners });
  }
  // Spend the shared family allowance on listener coverage and distinct policies first.
  for (const { listeners } of balancers) {
    for (const listener of listeners.items) {
      if (listener.policySource !== null && listener.sslPolicy !== null && !policies.has(listener.sslPolicy)) {
        const read = await walk.pages("pq.elbv2.ssl-policies", region, { listener: listener.policySource });
        policies.set(listener.sslPolicy, read.complete ? [...read.items] : null);
      }
    }
  }
  const detailed = [];
  for (const { listeners, ...balancer } of balancers) {
    const items = [];
    for (const listener of listeners.items) {
      const certificates =
        listener.protocol === "HTTPS" || listener.protocol === "TLS"
          ? await walk.pages("pq.elbv2.certificates", region, { listener: listener.listener })
          : { items: [], complete: true };
      items.push({ ...listener, certificates });
    }
    detailed.push({ ...balancer, listeners: { items, complete: listeners.complete } });
  }
  const tagged = [];
  for (const balancer of detailed) {
    const tagKeys = await walk.one("pq.elbv2.tag-keys", region, { loadBalancer: balancer.tagSource });
    tagged.push({ ...balancer, tagKeys });
  }
  return { complete: listed.complete, balancers: tagged, policies: Object.fromEntries(policies) };
}

async function classicBalancers(walk: PostQuantumWalk, region: string) {
  const listed = await walk.pages("pq.classic.load-balancers", region, {});
  const balancers = [];
  for (const balancer of listed.items) {
    const wanted = (balancer.listeners ?? []).some(
      ({ protocol, policyNames }) => secure(protocol) && policyNames.length,
    );
    const policies = wanted
      ? await walk.one("pq.classic.policies", region, { loadBalancer: balancer.loadBalancer })
      : [];
    balancers.push({ ...balancer, policies });
  }
  return { complete: listed.complete, balancers };
}

async function cloudFront(walk: PostQuantumWalk, region: string) {
  const listed = await walk.pages("pq.cloudfront.distributions", region, {});
  const tenants = await walk.pages("pq.cloudfront.tenants", region, {});
  const groups = await walk.pages("pq.cloudfront.groups", region, {});
  const distributions = [];
  const accessControls = new Map<string, unknown>();
  const vpcOrigins = new Map<string, unknown>();
  for (const { distribution } of listed.items) {
    const detail = await walk.one("pq.cloudfront.distribution", region, { parent: distribution });
    if (detail !== null) distributions.push(detail);
  }
  for (const detail of distributions) {
    for (const origin of detail.origins) {
      if (origin.vpcOrigin && origin.vpcOriginId && !vpcOrigins.has(origin.vpcOriginId))
        vpcOrigins.set(
          origin.vpcOriginId,
          await walk.one("pq.cloudfront.vpc-origin", region, { parent: origin.vpcOrigin }),
        );
    }
  }
  for (const detail of distributions) {
    for (const origin of detail.origins) {
      if (origin.accessControl && origin.accessControlId && !accessControls.has(origin.accessControlId))
        accessControls.set(
          origin.accessControlId,
          await walk.one("pq.cloudfront.origin-access-control", region, { parent: origin.accessControl }),
        );
    }
  }
  return {
    complete: listed.complete,
    distributions,
    accessControls: Object.fromEntries(accessControls),
    vpcOrigins: Object.fromEntries(vpcOrigins),
    tenants,
    groups,
  };
}

// Every post-quantum read through the broker: ELBv2 and Classic in each Region, then CloudFront once for the whole
// account in a partition that offers it. Each listing says whether it read to the end; a refusal or failure is a gap
// with its reason, never an empty answer.
export async function walkPostQuantum(
  reader: BrokeredReader,
  scope: Pick<Scope, "region"> & Partial<Pick<Scope, "partition">>,
  extra: readonly string[],
) {
  const { primary, regions } = runRegions([scope.region, ...extra]);
  const walk = new PostQuantumWalk(reader);
  const regional: Record<
    string,
    { loadBalancers: Awaited<ReturnType<typeof loadBalancers>>; classic: Awaited<ReturnType<typeof classicBalancers>> }
  > = {};
  for (const region of regions) {
    regional[region] = {
      loadBalancers: await loadBalancers(walk, region),
      classic: await classicBalancers(walk, region),
    };
  }
  const global = hasCloudFront(scope.partition ?? regionPartition(primary)) ? await cloudFront(walk, primary) : null;
  return {
    regions,
    regional,
    global,
    gaps: walk.gaps,
    receipts: Object.fromEntries(walk.receipts),
    skipped: Object.fromEntries(walk.skipped),
  };
}

// The host-side writer of the final report: exclusive create, no symlink followed, 0600, bounded.
export async function writeExclusive(path: string, payload: string | Buffer, limit: number): Promise<void> {
  const bytes = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
  if (!Number.isSafeInteger(limit) || limit < 0 || bytes.length > limit) throw new Error("REPORT_BYTES_LIMIT");
  const file = await open(
    path,
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
    0o600,
  );
  try {
    await file.writeFile(bytes);
  } finally {
    await file.close();
  }
}
