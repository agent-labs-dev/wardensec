// The Proof kinds. A Proof run turns attack agents loose in the estate inside a signed window; nothing about it happens
// without a keeper's passkey, and nothing in it is decided by a model.
//
//   proof.order     starts one run: class defend (it changes what Warden may do in the accounts: the run creates
//                   resources it owns and its attackers act there), the `defend.order` lock row, licence need
//                   "license" (a private run on any licence that verifies, the free Watch licence included). It binds
//                   the run id, the pack, the boundary and the change set by hash, the scope, the cost ceiling, the
//                   scan interval the window runs at, the anchor, the fixed Lake ingestion line the meter charges
//                   and a window of at most one day.
//   proof.seal      a keeper's signature over the finished statement's hash, for an applied order: class loud (it
//                   grants nothing), licence need "proof".
//   proof.publish   sends a sealed statement to the Proof log at one disclosure level: class access (it lets more
//                   people read), licence need "proof".
//   proof.end       ends a run's order, applied or still waiting: restraint (stopping is always safe), need "none".
//   proof.withdraw  takes a publication back, shown on the public page once sent to the log: restraint, need "none".
//
// The rules that depend on the ledger (the target is applied, one run id once, the licence at the record) are the
// fold's; this file reads bodies. The input is attacker-controlled: nothing here throws.
//
// This file imports only sibling kernel files.

import type { Json } from "../strictjson.js";
import { ACCOUNT, exactly, instantOf, isInt, isObject, isSha256, type JsonObject, ownFields, REGION } from "./read.js";

/** The run id every name a run owns carries (`wdp-<run>-`, tag `wardensec-proof=<run>`). */
export const PROOF_RUN_ID = /^[a-z0-9]{6,12}$/;
const CLUSTER_ARN = /^arn:aws[a-z-]*:eks:[a-z0-9-]+:\d{12}:cluster\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/;

export const PROOF_BOUNDS = Object.freeze({
  /** A run's window: one day at most. */
  max_window_s: 24 * 3600,
  /** The window opens at most this long after the order was drafted. */
  max_lead_s: 30 * 24 * 3600,
  /** The scan interval inside the window, seconds. Outside it the signed `scan.interval_seconds` holds. */
  min_scan_interval_s: 60,
  max_scan_interval_s: 86_400,
  /** The cost ceiling, US cents. Never shown in copy; the public page says only whether the run stayed within it. */
  max_ceiling_usd_cents: 100_000_000,
  max_accounts: 200,
  max_regions: 32,
  max_clusters: 32,
});

export const PROOF_ANCHORS = Object.freeze(["lake", "trail"] as const);
export type ProofAnchor = (typeof PROOF_ANCHORS)[number];
export const PROOF_LEVELS = Object.freeze(["public", "shared"] as const);
export type ProofLevel = (typeof PROOF_LEVELS)[number];
export const PROOF_WITHDRAW_REASONS = Object.freeze([
  "pack_withdrawn",
  "estate_changed",
  "superseded",
  "keeper_choice",
] as const);
export type ProofWithdrawReason = (typeof PROOF_WITHDRAW_REASONS)[number];

/** The fold's own refusals for the Proof kinds. */
export const PROOF_REFUSALS = Object.freeze(["proof_run_repeat", "proof_sealed", "proof_not_sealed"] as const);
export type ProofRefusal = (typeof PROOF_REFUSALS)[number];

export interface ProofOrder {
  readonly run_id: string;
  readonly pack_sha256: string;
  readonly boundary_sha256: string;
  readonly change_set_sha256: string;
  readonly scope: {
    readonly accounts: readonly string[];
    readonly regions: readonly string[];
    readonly clusters: readonly string[];
  };
  readonly ceiling_usd_cents: number;
  /**
   * The fixed CloudTrail Lake ingestion line, US cents, that the run's meter charges over the whole window. Preflight
   * sized it from the trail volume; the keeper signs it with the order so the meter and the ceiling use one figure.
   * Zero when the run anchors on the trail.
   */
  readonly lake_line_cents: number;
  readonly scan_interval_s: number;
  readonly anchor: ProofAnchor;
  readonly not_before: string;
  readonly not_before_ms: number;
  readonly expires: string;
  readonly expires_ms: number;
}

export interface ProofRef {
  readonly seq: number;
  readonly body_sha256: string;
}

export interface ProofSeal {
  readonly ref: ProofRef;
  readonly statement_sha256: string;
}

export interface ProofPublish {
  readonly ref: ProofRef;
  readonly statement_sha256: string;
  readonly level: ProofLevel;
}

export interface ProofWithdraw {
  readonly ref: ProofRef;
  readonly reason: ProofWithdrawReason;
}

// A list of `min` to `max` distinct strings each matching `re`, in ascending order (one order, one hash).
function sortedList(v: unknown, re: RegExp, min: number, max: number): readonly string[] | null {
  if (!Array.isArray(v) || v.length < min || v.length > max) return null;
  for (let i = 0; i < v.length; i += 1) {
    const x = v[i];
    if (typeof x !== "string" || !re.test(x)) return null;
    if (i > 0 && (v[i - 1] as string) >= x) return null;
  }
  return Object.freeze([...(v as string[])]);
}

function readRef(v: Json | undefined): ProofRef | null {
  if (!isObject(v) || !exactly(v, ["seq", "body_sha256"])) return null;
  const { seq, body_sha256 } = v;
  if (!isInt(seq, 0, Number.MAX_SAFE_INTEGER) || !isSha256(body_sha256)) return null;
  return Object.freeze({ seq, body_sha256 });
}

const ORDER_FIELDS = [
  "run_id",
  "pack_sha256",
  "boundary_sha256",
  "change_set_sha256",
  "scope",
  "ceiling_usd_cents",
  "lake_line_cents",
  "scan_interval_s",
  "anchor",
  "not_before",
  "expires",
] as const;

/** A `proof.order` body, or null. `createdMs` is the header's `created`: the window opens at or after it. */
export function readProofOrder(body: JsonObject, createdMs: number): ProofOrder | null {
  if (!ownFields(body, ORDER_FIELDS)) return null;
  const { run_id, pack_sha256, boundary_sha256, change_set_sha256, scope, ceiling_usd_cents, scan_interval_s } = body;
  if (typeof run_id !== "string" || !PROOF_RUN_ID.test(run_id)) return null;
  if (!isSha256(pack_sha256) || !isSha256(boundary_sha256) || !isSha256(change_set_sha256)) return null;
  if (!isObject(scope) || !exactly(scope, ["accounts", "regions", "clusters"])) return null;
  const accounts = sortedList(scope.accounts, ACCOUNT, 1, PROOF_BOUNDS.max_accounts);
  const regions = sortedList(scope.regions, REGION, 1, PROOF_BOUNDS.max_regions);
  const clusters = sortedList(scope.clusters, CLUSTER_ARN, 0, PROOF_BOUNDS.max_clusters);
  if (accounts === null || regions === null || clusters === null) return null;
  if (!isInt(ceiling_usd_cents, 1, PROOF_BOUNDS.max_ceiling_usd_cents)) return null;
  const lake_line_cents = body.lake_line_cents;
  if (!isInt(lake_line_cents, 0, PROOF_BOUNDS.max_ceiling_usd_cents)) return null;
  if (!isInt(scan_interval_s, PROOF_BOUNDS.min_scan_interval_s, PROOF_BOUNDS.max_scan_interval_s)) return null;
  const anchor = body.anchor;
  if (typeof anchor !== "string" || !(PROOF_ANCHORS as readonly string[]).includes(anchor)) return null;
  // The Lake line is charged only when Lake anchors, and a Lake line over the ceiling is the fallback's case.
  if (anchor === "trail" ? lake_line_cents !== 0 : lake_line_cents > ceiling_usd_cents) return null;
  const from = instantOf(body.not_before);
  const until = instantOf(body.expires);
  if (from === null || until === null || from < createdMs || until <= from) return null;
  if (until - from > PROOF_BOUNDS.max_window_s * 1000) return null;
  if (from - createdMs > PROOF_BOUNDS.max_lead_s * 1000) return null;
  return Object.freeze({
    run_id,
    pack_sha256,
    boundary_sha256,
    change_set_sha256,
    scope: Object.freeze({ accounts, regions, clusters }),
    ceiling_usd_cents,
    lake_line_cents,
    scan_interval_s,
    anchor: anchor as ProofAnchor,
    not_before: body.not_before as string,
    not_before_ms: from,
    expires: body.expires as string,
    expires_ms: until,
  });
}

/** A `proof.seal` body: the order it seals and the statement's SHA-256. */
export function readProofSeal(body: JsonObject): ProofSeal | null {
  if (!ownFields(body, ["ref", "statement_sha256"])) return null;
  const ref = readRef(body.ref);
  if (ref === null || !isSha256(body.statement_sha256)) return null;
  return Object.freeze({ ref, statement_sha256: body.statement_sha256 });
}

/** A `proof.publish` body: the seal it publishes, the statement's SHA-256 again and the disclosure level. */
export function readProofPublish(body: JsonObject): ProofPublish | null {
  if (!ownFields(body, ["ref", "statement_sha256", "level"])) return null;
  const ref = readRef(body.ref);
  const level = body.level;
  if (ref === null || !isSha256(body.statement_sha256)) return null;
  if (typeof level !== "string" || !(PROOF_LEVELS as readonly string[]).includes(level)) return null;
  return Object.freeze({ ref, statement_sha256: body.statement_sha256, level: level as ProofLevel });
}

/** A `proof.end` body: the order it ends. */
export function readProofEnd(body: JsonObject): ProofRef | null {
  return ownFields(body, ["ref"]) ? readRef(body.ref) : null;
}

/** A `proof.withdraw` body: the publication it withdraws and a closed reason. */
export function readProofWithdraw(body: JsonObject): ProofWithdraw | null {
  if (!ownFields(body, ["ref", "reason"])) return null;
  const ref = readRef(body.ref);
  const reason = body.reason;
  if (ref === null || typeof reason !== "string") return null;
  if (!(PROOF_WITHDRAW_REASONS as readonly string[]).includes(reason)) return null;
  return Object.freeze({ ref, reason: reason as ProofWithdrawReason });
}

/** An applied order as the fold lists it, with what ended it and what sealed it. */
export interface ProofOrderView {
  readonly seq: number | null;
  readonly body_sha256: string;
  readonly author: string;
  readonly effective_at: number;
  readonly order: ProofOrder;
  /** When an applied `proof.end` took effect, or null. */
  readonly ended_at: number | null;
  /** The statement an applied `proof.seal` bound to this order, or null. */
  readonly sealed: string | null;
}

/** An applied publication, with when an applied `proof.withdraw` took it back. */
export interface ProofPublishView {
  readonly seq: number | null;
  readonly body_sha256: string;
  readonly effective_at: number;
  readonly order: string;
  readonly statement_sha256: string;
  readonly level: ProofLevel;
  readonly withdrawn_at: number | null;
  /** The closed reason of the applied `proof.withdraw` that took it back, or null: the withdrawal notice names it. */
  readonly withdraw_reason: ProofWithdrawReason | null;
}

export interface ProofRecords {
  readonly orders: readonly ProofOrderView[];
  readonly publishes: readonly ProofPublishView[];
}

/**
 * The order whose window holds `nowMs` and that no `proof.end` has ended by then; the newest by effect when two
 * overlap. A run is live only inside its signed window: before `not_before` and from `expires` on, nothing it signed
 * applies.
 */
export function proofOrderLiveAt(records: ProofRecords, nowMs: number): ProofOrderView | null {
  let live: ProofOrderView | null = null;
  for (const o of records.orders) {
    if (nowMs < o.order.not_before_ms || nowMs >= o.order.expires_ms) continue;
    if (nowMs < o.effective_at || (o.ended_at !== null && o.ended_at <= nowMs)) continue;
    if (live === null || o.effective_at >= live.effective_at) live = o;
  }
  return live;
}
