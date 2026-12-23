// Unwatched known places and SCOPE_GAP_NEW (.5, closes AB M3). It never imports the run layer: the run hands it a
// structural view of its scope plan.

import type { UnwatchedPlaces } from "../../model/manifest.js";
import type { AccountId, ClusterName, Region } from "../../model/primitives.js";
import type { SelfSignal } from "../types.js";

// How a known-places read went (src/run/scope.ts KnownPlaceStatus, restated by shape so this module imports no run
// code). Only OK makes a listing authoritative.
export type KnownReadStatus = "OK" | "DENIED" | "FAILED" | "UNSCOPED";

// The register's word for a cluster (model/manifest.ts ClusterObservation).
export type ClusterMode = "resident" | "aws" | "excluded";

export interface KnownPlacesView {
  // Every account in the run's scope, the hub first.
  scoped_accounts: readonly AccountId[];
  // The organisation's ACTIVE accounts when the account list answered; null when it was not read or not readable.
  org_accounts: readonly AccountId[] | null;
  // One row per scoped account whose regions were resolved: the enabled regions the scan covers and the ones it does
  // not.
  regions: readonly {
    account: AccountId;
    status: KnownReadStatus;
    covered: readonly Region[];
    not_covered: readonly Region[];
  }[];
  // One row per eks:ListClusters call (scoped account and region).
  cluster_lists: readonly { account: AccountId; region: Region; status: KnownReadStatus }[];
  // Every cluster discovery returned, with its register mode.
  clusters: readonly { account: AccountId; region: Region; name: ClusterName; mode: ClusterMode }[];
}

// The record a run seals in its manifest's coverage block (model/manifest.ts UnwatchedPlaces) and the next run compares
// against.
export type { UnwatchedPlaces };
export type UnwatchedRegion = UnwatchedPlaces["regions"][number];
export type UnwatchedCluster = UnwatchedPlaces["clusters"][number];

export const NO_UNWATCHED: Readonly<UnwatchedPlaces> = Object.freeze({ accounts: [], regions: [], clusters: [] });

const SEP = "\u0000";
const regionKey = (r: UnwatchedRegion): string => `${r.account}${SEP}${r.region}`;
const clusterKey = (c: UnwatchedCluster): string => `${c.account}${SEP}${c.region}${SEP}${c.cluster}`;

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

function uniqueBy<T>(items: readonly T[], key: (t: T) => string): T[] {
  const seen = new Map<string, T>();
  for (const t of items) if (!seen.has(key(t))) seen.set(key(t), t);
  return [...seen.entries()].sort(([a], [b]) => cmp(a, b)).map(([, t]) => t);
}

// The places this run knows and does not read, with the previous run's places carried forward wherever this run's
// source did not answer.
export function unwatchedPlaces(view: KnownPlacesView, previous: UnwatchedPlaces | null): UnwatchedPlaces {
  const scoped = new Set(view.scoped_accounts);
  const prev = previous ?? NO_UNWATCHED;

  // Accounts: the organisation's list is the one source. Unread, the previous run's stand.
  const accountSource = view.org_accounts ?? prev.accounts;
  const accounts = [...new Set(accountSource.filter((a) => !scoped.has(a)))].sort(cmp);

  // Regions: per scoped account, ListRegions is authoritative when it answered; otherwise this run's list (the static
  // stand-in, or nothing when the account was not reached) joins the previous run's.
  const covered = new Set<string>();
  const regions: UnwatchedRegion[] = [];
  const answered = new Set<AccountId>();
  for (const row of view.regions) {
    if (!scoped.has(row.account)) continue;
    if (row.status === "OK") answered.add(row.account);
    for (const region of row.covered) covered.add(regionKey({ account: row.account, region }));
    for (const region of row.not_covered) regions.push({ account: row.account, region });
  }
  for (const r of prev.regions) {
    if (scoped.has(r.account) && !answered.has(r.account)) regions.push(r);
  }

  // Clusters: excluded ones, per account and region; a region whose listing did not answer keeps the previous run's.
  const listed = new Set<string>();
  for (const l of view.cluster_lists) {
    if (l.status === "OK") listed.add(regionKey(l));
  }
  const watchedClusters = new Set<string>();
  const clusters: UnwatchedCluster[] = [];
  for (const c of view.clusters) {
    if (!scoped.has(c.account)) continue;
    const place = { account: c.account, region: c.region, cluster: c.name };
    if (c.mode === "excluded") clusters.push(place);
    else watchedClusters.add(clusterKey(place));
  }
  for (const c of prev.clusters) {
    if (scoped.has(c.account) && !listed.has(regionKey(c))) clusters.push(c);
  }

  return {
    accounts,
    regions: uniqueBy(
      regions.filter((r) => !covered.has(regionKey(r))),
      regionKey,
    ),
    clusters: uniqueBy(
      clusters.filter((c) => !watchedClusters.has(clusterKey(c))),
      clusterKey,
    ),
  };
}

// The places unwatched now that the previous run did not hold unwatched: newly known, or newly out of scope. Empty when
// there is no previous record: a first run, or the first run after an upgrade, states its places and raises nothing,
// the discipline every baseline delta follows.
export function newlyUnwatched(current: UnwatchedPlaces, previous: UnwatchedPlaces | null): UnwatchedPlaces {
  if (previous === null) return { accounts: [], regions: [], clusters: [] };
  const accounts = new Set(previous.accounts);
  const regions = new Set(previous.regions.map(regionKey));
  const clusters = new Set(previous.clusters.map(clusterKey));
  return {
    accounts: current.accounts.filter((a) => !accounts.has(a)),
    regions: current.regions.filter((r) => !regions.has(regionKey(r))),
    clusters: current.clusters.filter((c) => !clusters.has(clusterKey(c))),
  };
}

// The subject token of each kind of place: closed, so the finding's subject is never estate text.
export const SCOPE_GAP_SUBJECTS = {
  account: "account",
  region: "region",
  cluster: "cluster",
  account_more: "account_more",
  region_more: "region_more",
  cluster_more: "cluster_more",
} as const;

// At most this many places of one kind are named one finding each per run; the rest are counted on one finding at the
// hub, so a newly listed organisation of hundreds of accounts files a bounded number of lines.
export const SCOPE_GAP_NAMED_MAX = 25;

// One SCOPE_GAP_NEW signal per newly unwatched place (bounded per kind), for V-025.
export function scopeGapSignals(
  current: UnwatchedPlaces,
  previous: UnwatchedPlaces | null,
  hubAccount: AccountId,
): SelfSignal[] {
  const fresh = newlyUnwatched(current, previous);
  const out: SelfSignal[] = [];
  const more = (kind: "account_more" | "region_more" | "cluster_more", n: number): void => {
    if (n <= 0) return;
    out.push({
      code: "SCOPE_GAP_NEW",
      account: hubAccount,
      subject: SCOPE_GAP_SUBJECTS[kind],
      facts: { kind: kind.replace(/_more$/, ""), more: n },
    });
  };

  for (const account of fresh.accounts.slice(0, SCOPE_GAP_NAMED_MAX)) {
    out.push({ code: "SCOPE_GAP_NEW", account, subject: SCOPE_GAP_SUBJECTS.account, facts: { kind: "account" } });
  }
  more("account_more", fresh.accounts.length - SCOPE_GAP_NAMED_MAX);

  for (const r of fresh.regions.slice(0, SCOPE_GAP_NAMED_MAX)) {
    out.push({
      code: "SCOPE_GAP_NEW",
      account: r.account,
      region: r.region,
      subject: SCOPE_GAP_SUBJECTS.region,
      facts: { kind: "region" },
    });
  }
  more("region_more", fresh.regions.length - SCOPE_GAP_NAMED_MAX);

  for (const c of fresh.clusters.slice(0, SCOPE_GAP_NAMED_MAX)) {
    out.push({
      code: "SCOPE_GAP_NEW",
      account: c.account,
      cluster: c.cluster,
      subject: SCOPE_GAP_SUBJECTS.cluster,
      facts: { kind: "cluster", region: c.region },
    });
  }
  more("cluster_more", fresh.clusters.length - SCOPE_GAP_NAMED_MAX);
  return out;
}

// The headline the console and the facts draw ("watching 48 of 51 accounts; 3 not in scope"): watched places from the
// scope, unwatched from the record.
export interface UnwatchedCounts {
  accounts: { watched: number; unwatched: number };
  regions: { watched: number; unwatched: number };
  clusters: { watched: number; unwatched: number };
}

export function unwatchedCounts(
  watched: { accounts: number; regions: number; clusters: number },
  u: UnwatchedPlaces,
): UnwatchedCounts {
  return {
    accounts: { watched: watched.accounts, unwatched: u.accounts.length },
    regions: { watched: watched.regions, unwatched: u.regions.length },
    clusters: { watched: watched.clusters, unwatched: u.clusters.length },
  };
}
