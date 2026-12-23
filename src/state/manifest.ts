import type { EventRecord } from "../model/event.js";
import { type EvidenceRecord, KIND_COLLECTOR } from "../model/evidence.js";
import { NOT_PUSHED } from "../model/ledger.js";
import {
  type BaselineStatus,
  type EvidenceIndexEntry,
  GENESIS_CHAIN_HASH,
  type RunState,
  type SnapshotManifest,
} from "../model/manifest.js";
import type { Eid, IsoDateTime, RunId, Sha256Hex } from "../model/primitives.js";
import type { CollectorId, CollectorReceipt } from "../model/receipt.js";
import { isStateError } from "./errors.js";
import type { PostRecord, RunListing, Snapshot, StateStore } from "./s3.js";

// Baseline selection and acceptance semantics: the manifest is the acceptance record; the baseline is the most recent
// manifest in {COMPLETE, PARTIAL} passing the digest cross-check that the ledger records; a PARTIAL manifest
// contributes only scopes whose receipts were OK; a manifest without a confirmed post is re-posted once.
//
// "That the ledger records" is the clause a crash needs. Step 10 writes the manifest before the post, the post
// record and the ledger record, so a pod killed in between leaves a manifest that says COMPLETE over a run that never
// finished: nothing was delivered, the dead-man never counted it, and its successor chained from the ledger head
// past it. Read as a baseline it was a completed run in every reader but the ledger, and the chain walk two runs
// later read the resulting fork as an edit (RUN_CHAIN_BROKEN, CRITICAL). The ledger is written last and is the
// authority on which runs completed, so a manifest newer than its head is `unrecorded` — a run that stopped before
// it finished — and a manifest a later run named in `set_aside` is the same run, already reported.

export type DigestVerdict = "OK" | "SUSPECT" | "UNVERIFIED";

export type BaselineSkipReason =
  | "no_manifest"
  | "invalid"
  | "foreign"
  | "state"
  | "digest_suspect"
  // A manifest newer than the newest ledger record: the run wrote it and stopped before the ledger recorded it.
  | "unrecorded"
  // A manifest a later run already set aside as unrecorded (SnapshotManifest.set_aside).
  | "set_aside";

export interface BaselineSkip {
  run_id: RunId;
  reason: BaselineSkipReason;
  state?: RunState;
}

// "<collector>|<account>/<region|cluster>": the unit of positive observation (one receipt).
export type ScopeId = string;

export interface Baseline {
  mode: "BASELINE" | "BOOTSTRAP";
  manifest: SnapshotManifest | null;
  run_id: RunId | null;
  status: BaselineStatus;
  partial: boolean;
  // "all" for a COMPLETE baseline; the OK receipt scopes of a PARTIAL one.
  ok_scopes: ReadonlySet<ScopeId> | "all";
  // Manifest present, post.json absent or not 200: the successor re-posts the NEW set once, labelled
  // "re-posted (unconfirmed delivery)".
  unconfirmed_post: boolean;
  // unconfirmed_post || manifest.repost_next [H11].
  repost: boolean;
  skipped: BaselineSkip[];
  // Tokens for V-025: STATE_UNREADABLE when the listing or a manifest read failed outright.
  issues: string[];
}

export interface SelectBaselineOptions {
  listing?: readonly RunListing[];
  // previous Job pod imageID vs manifest.image_digest. Absent → UNVERIFIED, never OK.
  verifyDigest?: (manifest: SnapshotManifest) => Promise<DigestVerdict>;
  // How many runs back to look before declaring BOOTSTRAP; every skip is reported.
  max_candidates?: number;
  // The run id of the newest ledger record (LedgerHeads.head), null when the ledger records no run at all. A
  // manifest newer than it is `unrecorded` and never a baseline. Absent: the ledger was not consulted and every
  // manifest is taken at its word, which is what a caller with no ledger (a unit fixture, a read-only tool) gets.
  newest_recorded?: RunId | null;
}

// A manifest the ledger has not recorded: newer than its newest record, or every manifest when it records none.
export function isUnrecorded(runId: RunId, newestRecorded: RunId | null | undefined): boolean {
  if (newestRecorded === undefined) return false;
  return newestRecorded === null || runId > newestRecorded;
}

const BASELINE_STATES: ReadonlySet<RunState> = new Set<RunState>(["COMPLETE", "PARTIAL"]);

export function bootstrapBaseline(skipped: BaselineSkip[] = [], issues: string[] = []): Baseline {
  return {
    mode: "BOOTSTRAP",
    manifest: null,
    run_id: null,
    status: "NONE",
    partial: false,
    ok_scopes: "all",
    unconfirmed_post: false,
    repost: false,
    skipped,
    issues,
  };
}

/**
 * How a run's chain stands: `first` when its ledger holds no record, `leads` when no other profile's chain began first,
 * and `sibling` the watch start the other profile's chain head recorded (null: none, or unread).
 */
export interface WatchChain {
  readonly first: boolean;
  readonly leads: boolean;
  readonly sibling?: IsoDateTime | null;
}

/**
 * What the run's authority fold says of the install's first genesis: when it was written (`at`); `none`, the first
 * generation's ledger was read and holds no genesis yet; `unread`, the fold cannot say.
 */
export type GenesisRead = { readonly at: IsoDateTime } | "none" | "unread";

// Judged from while the ledger holds no genesis: after any row's time (audit rows and GuardDuty pass the trail read).
export const NOT_YET_WATCHING: IsoDateTime = "9999-12-31T23:59:59.999Z";

/** The install's watch start as one run holds it. */
export interface WatchStart {
  /** The instant the run judges from: a call before it is history. null: unknown, and nothing is history. */
  readonly since: IsoDateTime | null;
  /** What the run's manifest records as `watching_since`: a recorded start carried, else the first genesis. */
  readonly recorded: IsoDateTime | null;
}

/**
 * When the install began watching: its first signature. A start once recorded by either chain is carried and never
 * replaced (the leading chain's first); else the first genesis as the fold verified it. Before genesis nothing a run
 * reads is judged and nothing is recorded. A fold that cannot say, with nothing recorded, falls back to the chain's
 * first read end, so a failed read judges rather than hides; that fallback is never recorded, and past the chain's
 * second run there is none to fall back to: everything is judged.
 */
export function watchingSinceOf(
  baseline: Baseline | null,
  chain: WatchChain,
  genesis: GenesisRead,
  readEnd: IsoDateTime,
): WatchStart {
  const m = baseline?.manifest ?? null;
  const own = m?.watching_since ?? null;
  const sibling = chain.sibling ?? null;
  const carried = chain.leads ? (own ?? sibling) : (sibling ?? own);
  const recorded = carried ?? (typeof genesis === "object" ? genesis.at : null);
  if (recorded !== null) return { since: recorded, recorded };
  if (genesis === "none") return { since: NOT_YET_WATCHING, recorded: null };
  const chainFirst = m === null ? null : m.prev_chain_hash === GENESIS_CHAIN_HASH ? m.event_window.to : null;
  return { since: chain.first ? readEnd : chainFirst, recorded: null };
}

export function scopeId(collector: CollectorId, account: string, scope: string): ScopeId {
  return `${collector}|${account}/${scope}`;
}

export function receiptScopeId(r: Pick<CollectorReceipt, "collector" | "account" | "region" | "cluster">): ScopeId {
  return scopeId(r.collector, r.account, r.cluster ?? r.region ?? "?");
}

// The receipt that vouches for a record; null for the synthetic `canary` kind and the `sw.*` inventory kinds, which
// never enter a baseline.
export function evidenceScopeId(e: Pick<EvidenceRecord, "kind" | "source">): ScopeId | null {
  const collector = KIND_COLLECTOR[e.kind];
  if (collector === null) return null;
  return scopeId(collector, e.source.account, e.source.cluster ?? e.source.region);
}

export function eventScopeId(t: Pick<EventRecord, "account" | "region">): ScopeId {
  return scopeId("cloudtrail-events", t.account, t.region);
}

export function okScopes(manifest: SnapshotManifest): Set<ScopeId> {
  const out = new Set<ScopeId>();
  for (const r of manifest.coverage.receipts) if (r.status === "OK") out.add(receiptScopeId(r));
  return out;
}

export function scopeContributes(baseline: Baseline, scope: ScopeId | null): boolean {
  if (baseline.mode === "BOOTSTRAP" || scope === null) return false;
  return baseline.ok_scopes === "all" || baseline.ok_scopes.has(scope);
}

// A push that landed (200) or one that owed nobody (NOT_PUSHED: nowhere to push, or nothing to itemise) is confirmed;
// every other status names what failed, and a missing record is unconfirmed.
export function postConfirmed(post: PostRecord | null): boolean {
  return post !== null && (post.push_status === 200 || post.push_status === NOT_PUSHED);
}

// Walks runs newest → oldest. A SUSPECT manifest is skipped and reported, so a compromised run's plantings
// show as NEW against the last trusted baseline instead of hiding behind PERSISTING.
export async function selectBaseline(store: StateStore, options: SelectBaselineOptions = {}): Promise<Baseline> {
  const verifyDigest = options.verifyDigest ?? (() => Promise.resolve<DigestVerdict>("UNVERIFIED"));
  const max = options.max_candidates ?? 50;
  const skipped: BaselineSkip[] = [];
  // Runs a manifest read on the way down named as set aside. ULIDs order by time, so a claim is always met before
  // the run it names.
  const setAside = new Set<RunId>();
  let listing: readonly RunListing[];
  try {
    listing = options.listing ?? (await store.listRuns());
  } catch {
    return bootstrapBaseline([], ["STATE_UNREADABLE"]);
  }
  for (const run of listing.slice(0, max)) {
    if (!run.manifest) {
      skipped.push({ run_id: run.run_id, reason: "no_manifest" });
      continue;
    }
    if (isUnrecorded(run.run_id, options.newest_recorded)) {
      skipped.push({ run_id: run.run_id, reason: "unrecorded" });
      continue;
    }
    if (setAside.has(run.run_id)) {
      skipped.push({ run_id: run.run_id, reason: "set_aside" });
      continue;
    }
    let manifest: SnapshotManifest | null;
    try {
      manifest = await store.getManifest(run.run_id);
    } catch (e) {
      if (isStateError(e, "STATE_OBJECT_INVALID")) {
        skipped.push({ run_id: run.run_id, reason: "invalid" });
        continue;
      }
      return bootstrapBaseline(skipped, ["STATE_UNREADABLE"]);
    }
    if (manifest === null) {
      skipped.push({ run_id: run.run_id, reason: "no_manifest" });
      continue;
    }
    if (manifest.instance_id !== store.instance_id) {
      skipped.push({ run_id: run.run_id, reason: "foreign" });
      continue;
    }
    for (const id of manifest.set_aside ?? []) setAside.add(id);
    if (!BASELINE_STATES.has(manifest.state)) {
      skipped.push({ run_id: run.run_id, reason: "state", state: manifest.state });
      continue;
    }
    const verdict = await verifyDigest(manifest);
    if (verdict === "SUSPECT") {
      skipped.push({ run_id: run.run_id, reason: "digest_suspect", state: manifest.state });
      continue;
    }
    const post = run.post ? await store.getPost(run.run_id) : null;
    const unconfirmed = !postConfirmed(post);
    const partial = manifest.state === "PARTIAL";
    return {
      mode: "BASELINE",
      manifest,
      run_id: manifest.run_id,
      status: verdict,
      partial,
      ok_scopes: partial ? okScopes(manifest) : "all",
      unconfirmed_post: unconfirmed,
      repost: unconfirmed || manifest.repost_next,
      skipped,
      issues: [],
    };
  }
  return bootstrapBaseline(skipped);
}

export interface BaselineView {
  evidence: EvidenceRecord[];
  events: EventRecord[];
  index: Record<Eid, EvidenceIndexEntry>;
  excluded_evidence: number;
  excluded_events: number;
}

// The baseline's positively observed records: everything for COMPLETE, OK scopes only for PARTIAL, nothing on
// BOOTSTRAP. Records outside contributing scopes are UNOBSERVED for the differ, never GONE.
export function baselineView(baseline: Baseline, snapshot: Snapshot | null): BaselineView {
  const view: BaselineView = { evidence: [], events: [], index: {}, excluded_evidence: 0, excluded_events: 0 };
  if (snapshot === null || baseline.mode === "BOOTSTRAP") return view;
  for (const e of snapshot.evidence) {
    if (scopeContributes(baseline, evidenceScopeId(e))) {
      view.evidence.push(e);
      view.index[e.eid] = { ahash: e.ahash, vhash: e.vhash };
    } else view.excluded_evidence += 1;
  }
  for (const t of snapshot.events) {
    if (scopeContributes(baseline, eventScopeId(t))) view.events.push(t);
    else view.excluded_events += 1;
  }
  return view;
}

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

// The 48-bit millisecond timestamp in a ULID's first ten characters.
export function ulidTime(runId: RunId): Date {
  let ms = 0;
  for (const ch of runId.slice(0, 10)) ms = ms * 32 + CROCKFORD.indexOf(ch);
  return new Date(ms);
}

const DAY_MS = 24 * 3600 * 1000;

// fingerprint → resolved_at for findings RESOLVED within `days` of `now` (REOPENED index over findings/).
export async function resolvedWithin(
  store: StateStore,
  listing: readonly RunListing[],
  days: number,
  now: Date,
  maxBoards = 60,
): Promise<Map<Sha256Hex, IsoDateTime>> {
  const out = new Map<Sha256Hex, IsoDateTime>();
  const since = now.getTime() - days * DAY_MS;
  let read = 0;
  for (const run of listing) {
    if (!run.manifest || ulidTime(run.run_id).getTime() < since) continue;
    if (read >= maxBoards) break;
    read += 1;
    const board = await store.getFindings(run.run_id);
    if (board === null) continue;
    for (const f of board.findings) {
      if (f.state !== "RESOLVED" || f.resolved_at === undefined) continue;
      if (Date.parse(f.resolved_at) < since) continue;
      const prev = out.get(f.fingerprint);
      if (prev === undefined || prev < f.resolved_at) out.set(f.fingerprint, f.resolved_at);
    }
  }
  return out;
}
