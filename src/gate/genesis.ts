import type { GateOp } from "./api.js";

// Before and after genesis. The gate's `GENESIS_HASH` variable is empty when the bootstrap tree creates it. Pre-genesis
// holds only while that variable is empty AND a strongly consistent listing of the authority bucket shows no position-0
// record; then keeper parameters are taken as `pre_genesis` and no adoption is required (genesis adopts its own
// release). Before the hub stack creates the authority bucket, `AUTHORITY_BUCKET` is empty and the gate is pre-genesis
// by definition.
//
// After genesis: a listing that shows a genesis record, or a non-empty `GENESIS_HASH`, means post-genesis. The
// variable set with the listing unreadable or empty, an empty or changed bucket, or a listed genesis other than the
// one the variable names is `GATE_FOLD_DEGRADED`: the gate refuses everything but `status` and `sweep` (fail closed).
// Nothing here reads a clock or the network; the caller hands in the variables and what the listing showed.
//
// (wiring audit 2, B2): an empty `AUTHORITY_BUCKET` is not proof that no genesis exists. Until A06c sets it the gate
// also lists its install's first-generation authority bucket by name (the bucket the hub names after A06), and a
// genesis there means the gate is degraded, never pre-genesis: it takes no keeper value on the installer's authority
// once a genesis exists. A bucket that does not exist yet holds no genesis; one that cannot be listed is degraded.

export interface GateVariables {
  /** `GENESIS_HASH`: empty, or the read-back genesis record hash. */
  readonly genesisHash: string;
  /** `AUTHORITY_BUCKET`: empty until the hub stack's output is planned into the gate. */
  readonly authorityBucket: string;
}

/**
 * What a strongly consistent listing of the authority bucket showed. `genesis` is the position-0 record when there is
 * one: its record hash and the authority bucket it signed (`install.authority_bucket`).
 */
export type AuthorityListing =
  | { readonly read: true; readonly genesis: { readonly hash: string; readonly authority_bucket: string } | null }
  | { readonly read: false; readonly refusal?: string };

export type GateMode =
  | { readonly mode: "pre_genesis" }
  | { readonly mode: "post_genesis"; readonly genesis_hash: string }
  | { readonly mode: "degraded"; readonly code: "GATE_FOLD_DEGRADED"; readonly detail: string };

const HEX64 = /^[0-9a-f]{64}$/;
const BUCKET = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;

function degraded(detail: string): GateMode {
  return { mode: "degraded", code: "GATE_FOLD_DEGRADED", detail };
}

/**
 * The gate's mode. `listing` is null when there was no bucket to list (an empty `AUTHORITY_BUCKET`), or when the
 * caller did not list.
 */
export function gateMode(
  vars: GateVariables,
  listing: AuthorityListing | null,
  firstGeneration: AuthorityListing | null = null,
): GateMode {
  const { genesisHash, authorityBucket } = vars;
  if (genesisHash !== "" && !HEX64.test(genesisHash)) return degraded("GENESIS_HASH is not a record hash");
  if (authorityBucket !== "" && !BUCKET.test(authorityBucket)) return degraded("AUTHORITY_BUCKET is not a bucket name");
  if (genesisHash === "") {
    if (authorityBucket === "") {
      // `firstGeneration` is what the install's first authority bucket showed, listed by name; null when not listed.
      if (firstGeneration !== null && !firstGeneration.read) {
        return degraded("AUTHORITY_BUCKET is empty and the install's ledger bucket could not be listed");
      }
      if (firstGeneration?.read === true && firstGeneration.genesis !== null) {
        return degraded(
          "a first signature exists and AUTHORITY_BUCKET is empty: the install service takes nothing on the installer's word",
        );
      }
      return { mode: "pre_genesis" };
    }
    if (listing?.read === false && listing.refusal !== undefined) {
      return degraded(`the first signature does not verify (${listing.refusal})`);
    }
    if (listing === null || !listing.read) return degraded("the ledger bucket could not be listed");
    if (listing.genesis === null) return { mode: "pre_genesis" };
    if (listing.genesis.authority_bucket !== authorityBucket) {
      return degraded(
        `first signature signed bucket ${listing.genesis.authority_bucket}, AUTHORITY_BUCKET is ${authorityBucket}`,
      );
    }
    return { mode: "post_genesis", genesis_hash: listing.genesis.hash };
  }
  if (authorityBucket === "") return degraded("GENESIS_HASH is set and AUTHORITY_BUCKET is empty");
  if (listing === null || !listing.read) return degraded("GENESIS_HASH is set and the ledger bucket is unreadable");
  if (listing.genesis === null) return degraded("GENESIS_HASH is set and the ledger bucket holds no first signature");
  if (listing.genesis.hash !== genesisHash) {
    return degraded(`GENESIS_HASH is ${genesisHash}, the listed first signature is ${listing.genesis.hash}`);
  }
  if (listing.genesis.authority_bucket !== authorityBucket) {
    return degraded(
      `first signature signed bucket ${listing.genesis.authority_bucket}, AUTHORITY_BUCKET is ${authorityBucket}`,
    );
  }
  return { mode: "post_genesis", genesis_hash: genesisHash };
}

/** A degraded gate answers `status` and `sweep` and nothing else. */
export function opAllowed(op: GateOp, mode: GateMode): boolean {
  if (mode.mode !== "degraded") return true;
  return op === "status" || op === "sweep";
}

/**
 * How a mode takes keeper parameters and adoption: pre-genesis on the installer's authority, else signed. once any
 * listing the gate read shows a genesis, signed, whatever the mode says.
 */
export function modeRules(
  mode: GateMode,
  seen: readonly (AuthorityListing | null)[] = [],
): { readonly keeperParams: "pre_genesis" | "signed"; adoption: boolean } {
  const genesis = seen.some((l) => l?.read === true && l.genesis !== null);
  return mode.mode === "pre_genesis" && !genesis
    ? { keeperParams: "pre_genesis", adoption: false }
    : { keeperParams: "signed", adoption: true };
}
