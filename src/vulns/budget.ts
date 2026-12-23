// Package budgets.

export const PER_RESOURCE_MAX = 20_000;
export const RUN_MAX = 2_000_000;
export const OUTLIER_FACTOR = 4;

export interface BudgetInput {
  // Opaque resource reference; only compared and echoed back.
  resource: string;
  // How many package rows the source says it holds for this resource (SSM's entry count, an SBOM's component count).
  reported: number;
  // The previous run ranked it internet-facing or as having high-impact access.
  priority?: boolean | undefined;
  // Image family (AMI family) the median is taken over.
  family?: string | undefined;
  // The source's content hash for the list (SSM ContentHash), when it gives one before the read.
  content_hash?: string | undefined;
}

export interface BudgetOptions {
  runMax?: number;
  perResourceMax?: number;
}

export interface ResourcePlan {
  resource: string;
  reported: number;
  admitted: number;
  excess: number;
  partial: boolean;
  outlier: boolean;
  tier: 0 | 1 | 2;
}

export interface ReadPlan {
  // In read order: tier, then resource (byte order).
  resources: ResourcePlan[];
  rows_admitted: number;
  rows_excess: number;
  partial: boolean;
  // Hosts read last for reporting unusually many packages, in byte order.
  outliers: string[];
}

const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

function count(n: number): number {
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

function median(values: number[]): number {
  const s = [...values].sort((a, b) => a - b);
  const mid = s.length >> 1;
  return s.length % 2 === 1 ? (s[mid] as number) : ((s[mid - 1] as number) + (s[mid] as number)) / 2;
}

interface Unit {
  key: string;
  members: BudgetInput[];
  need: number;
  tier: 0 | 1 | 2;
  outlier: boolean;
  got: number;
}

// Max-min fair fill of `budget` across units, ascending need; ties and the floor remainder go in key order.
function waterFill(units: Unit[], budget: number): number {
  const order = [...units].sort((a, b) => a.need - b.need || byteOrder(a.key, b.key));
  let left = budget;
  for (let i = 0; i < order.length; i++) {
    const u = order[i] as Unit;
    const share = Math.floor(left / (order.length - i));
    u.got = Math.min(u.need, share);
    left -= u.got;
  }
  for (const u of [...units].sort((a, b) => byteOrder(a.key, b.key))) {
    if (left === 0) break;
    const more = Math.min(u.need - u.got, left);
    u.got += more;
    left -= more;
  }
  return budget - left;
}

export function planReads(inputs: readonly BudgetInput[], options: BudgetOptions = {}): ReadPlan {
  const runMax = count(options.runMax ?? RUN_MAX);
  const perMax = count(options.perResourceMax ?? PER_RESOURCE_MAX);

  // One entry per resource: a resource listed twice keeps its largest report and any priority.
  const byResource = new Map<string, BudgetInput>();
  for (const i of inputs) {
    const prev = byResource.get(i.resource);
    const reported = count(i.reported);
    if (prev === undefined) byResource.set(i.resource, { ...i, reported });
    else
      byResource.set(i.resource, {
        ...prev,
        reported: Math.max(prev.reported, reported),
        priority: prev.priority === true || i.priority === true,
      });
  }
  const all = [...byResource.values()].sort((a, b) => byteOrder(a.resource, b.resource));

  // Outliers against their family's median, over families of at least two.
  const families = new Map<string, number[]>();
  for (const r of all)
    if (r.family !== undefined) families.set(r.family, [...(families.get(r.family) ?? []), r.reported]);
  const outlierOf = (r: BudgetInput): boolean => {
    if (r.family === undefined) return false;
    const counts = families.get(r.family) ?? [];
    return counts.length >= 2 && r.reported > OUTLIER_FACTOR * median(counts);
  };

  // Units: resources sharing a content hash are charged once.
  const units = new Map<string, Unit>();
  for (const r of all) {
    const key = r.content_hash === undefined ? `r\u0000${r.resource}` : `h\u0000${r.content_hash}`;
    const u = units.get(key);
    if (u === undefined) units.set(key, { key, members: [r], need: 0, tier: 1, outlier: false, got: 0 });
    else u.members.push(r);
  }
  for (const u of units.values()) {
    u.need = Math.min(perMax, Math.max(...u.members.map((m) => m.reported)));
    u.outlier = u.members.every(outlierOf);
    u.tier = u.members.some((m) => m.priority === true) ? 0 : u.outlier ? 2 : 1;
  }

  let left = runMax;
  for (const tier of [0, 1, 2] as const)
    left -= waterFill(
      [...units.values()].filter((u) => u.tier === tier),
      left,
    );

  const resources: ResourcePlan[] = [];
  for (const u of units.values()) {
    for (const m of u.members) {
      const admitted = Math.min(u.got, m.reported);
      resources.push({
        resource: m.resource,
        reported: m.reported,
        admitted,
        excess: m.reported - admitted,
        partial: admitted < m.reported,
        outlier: outlierOf(m),
        tier: u.tier,
      });
    }
  }
  resources.sort((a, b) => a.tier - b.tier || byteOrder(a.resource, b.resource));
  const rows_admitted = [...units.values()].reduce((s, u) => s + u.got, 0);
  // Per unit, like rows_admitted: resources sharing one list owe its excess once.
  const rows_excess = [...units.values()].reduce(
    (s, u) => s + Math.max(...u.members.map((m) => m.reported)) - u.got,
    0,
  );
  return {
    resources,
    rows_admitted,
    rows_excess,
    partial: rows_excess > 0,
    outliers: resources
      .filter((r) => r.outlier && r.tier === 2)
      .map((r) => r.resource)
      .sort(byteOrder),
  };
}
