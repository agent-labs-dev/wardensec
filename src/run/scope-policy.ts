// Watch scope, read at use. Warden always watches itself: the hub account and the cluster it runs in are never left
// out, whatever a record says (the row refuses that too: `scope_self_excluded`).

import type { PolicyFile } from "../model/config.js";
import { GLOBAL_REGION, sha256Hex } from "../model/primitives.js";

type Mode = "all" | "only" | "except";

/** The signed scope rows, as the fold's policy carries them (model/config.ts PolicyFile `scope`). */
export interface ScopeNarrowing {
  readonly accounts: { readonly mode: Mode; readonly accounts: readonly string[] };
  readonly regions: { readonly mode: "all" | "only"; readonly regions: readonly string[] };
  readonly clusters: { readonly mode: Mode; readonly clusters: readonly string[] };
}

/** The scope of a fold's policy. The schema holds each list to its row; its computed field names lose the types. */
export function scopeOf(policy: PolicyFile): ScopeNarrowing {
  return policy.scope as unknown as ScopeNarrowing;
}

/** No narrowing: every account, region and cluster planning finds. */
export const WATCH_ALL: ScopeNarrowing = Object.freeze({
  accounts: { mode: "all" as const, accounts: [] },
  regions: { mode: "all" as const, regions: [] },
  clusters: { mode: "all" as const, clusters: [] },
});

/** Compare the scope whose AWS reads were planned with the signed scope now in force. */
export function regionClusterScopeHash(regions: unknown, clusters: unknown): string {
  const shape = (value: unknown, key: string) => {
    const scope = value as Readonly<Record<string, unknown>> | undefined;
    const items = scope?.[key];
    const mode = scope?.mode ?? "all";
    return [mode, mode === "all" || !Array.isArray(items) ? [] : [...new Set(items)].sort()];
  };
  return sha256Hex(JSON.stringify([shape(regions, "regions"), shape(clusters, "clusters")]));
}

function listed(mode: Mode, items: readonly string[], item: string): boolean {
  if (mode === "only") return items.includes(item);
  if (mode === "except") return !items.includes(item);
  return true;
}

/** Whether the scanner reads this account. The hub account always. */
export function accountWatched(n: ScopeNarrowing, account: string, hub: string): boolean {
  return account === hub || listed(n.accounts.mode, n.accounts.accounts, account);
}

/** Whether the scanner reads this region. The global services' region always. */
export function regionWatched(n: ScopeNarrowing, region: string): boolean {
  return region === GLOBAL_REGION || listed(n.regions.mode, n.regions.regions, region);
}

// account/region/name of an EKS cluster ARN the row admitted (policykeys/watch.ts CLUSTER_ARN).
function clusterKey(arn: string): string | null {
  const m = /^arn:aws(?:-[a-z]+)*:eks:([a-z]{2}(?:-[a-z]+)+-[0-9]):([0-9]{12}):cluster\/(.+)$/.exec(arn);
  return m === null ? null : `${m[2]}/${m[1]}/${m[3]}`;
}

/** Whether the scanner reads this cluster. The cluster Warden runs in always. */
export function clusterWatched(
  n: ScopeNarrowing,
  c: { readonly account: string; readonly region: string; readonly name: string; readonly resident: boolean },
): boolean {
  if (c.resident || n.clusters.mode === "all") return true;
  const keys = n.clusters.clusters.map(clusterKey).filter((k): k is string => k !== null);
  return listed(n.clusters.mode, keys, `${c.account}/${c.region}/${c.name}`);
}
