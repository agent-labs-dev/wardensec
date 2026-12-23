import { describe, expect, it } from "vitest";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { type AuthorityListing, gateMode, opAllowed } from "./genesis.js";
import { type AuthorityReader, authorityListing } from "./main.js";

// Before and after genesis. Pre-genesis holds only while GENESIS_HASH is empty and a strongly consistent listing of the
// authority bucket shows no position-0 record; a genesis record ends it even with the variable empty; the variable set
// with an unreadable or empty listing is GATE_FOLD_DEGRADED, and a degraded gate refuses everything but status and
// sweep. With GENESIS_HASH set, an empty or changed AUTHORITY_BUCKET is refused.

const G = "9".repeat(64);
const BUCKET = "wardensec-authority-111122223333-abcd2345-g01";
const empty: AuthorityListing = { read: true, genesis: null };
const founded: AuthorityListing = { read: true, genesis: { hash: G, authority_bucket: BUCKET } };
const unreadable: AuthorityListing = { read: false };

describe("gate mode", () => {
  it("is pre-genesis only when the variable is empty and the listing shows no position 0", () => {
    expect(gateMode({ genesisHash: "", authorityBucket: BUCKET }, empty)).toEqual({ mode: "pre_genesis" });
    expect(gateMode({ genesisHash: "", authorityBucket: BUCKET }, unreadable)).toMatchObject({
      mode: "degraded",
      code: "GATE_FOLD_DEGRADED",
    });
  });

  it("is pre-genesis by definition before the authority bucket exists", () => {
    expect(gateMode({ genesisHash: "", authorityBucket: "" }, null)).toEqual({ mode: "pre_genesis" });
  });

  it("ends at a genesis record, even with the variable still empty", () => {
    expect(gateMode({ genesisHash: "", authorityBucket: BUCKET }, founded)).toEqual({
      mode: "post_genesis",
      genesis_hash: G,
    });
    expect(gateMode({ genesisHash: G, authorityBucket: BUCKET }, founded)).toEqual({
      mode: "post_genesis",
      genesis_hash: G,
    });
  });

  it("is degraded with the variable set and the listing unreadable or empty", () => {
    for (const l of [unreadable, empty, null]) {
      expect(gateMode({ genesisHash: G, authorityBucket: BUCKET }, l)).toMatchObject({
        mode: "degraded",
        code: "GATE_FOLD_DEGRADED",
      });
    }
  });

  it("is degraded when the bucket is emptied or changed after genesis, or the listed genesis is another", () => {
    expect(gateMode({ genesisHash: G, authorityBucket: "" }, null)).toMatchObject({ mode: "degraded" });
    const moved = { read: true, genesis: { hash: G, authority_bucket: `${BUCKET.slice(0, -1)}2` } } as const;
    expect(gateMode({ genesisHash: G, authorityBucket: BUCKET }, moved)).toMatchObject({ mode: "degraded" });
    const other = { read: true, genesis: { hash: "8".repeat(64), authority_bucket: BUCKET } } as const;
    expect(gateMode({ genesisHash: G, authorityBucket: BUCKET }, other)).toMatchObject({ mode: "degraded" });
  });

  it("refuses a malformed variable rather than reading it as empty", () => {
    expect(gateMode({ genesisHash: "not-a-hash", authorityBucket: BUCKET }, empty)).toMatchObject({
      mode: "degraded",
    });
  });
});

describe("what each mode allows", () => {
  it("a degraded gate answers only status and sweep", () => {
    const degraded = { mode: "degraded", code: "GATE_FOLD_DEGRADED", detail: "x" } as const;
    expect(opAllowed("status", degraded)).toBe(true);
    expect(opAllowed("sweep", degraded)).toBe(true);
    for (const op of ["plan", "apply", "discard", "kube.plan", "kube.apply", "reconcile"] as const) {
      expect(opAllowed(op, degraded)).toBe(false);
    }
    for (const op of ["plan", "apply", "discard", "kube.plan", "kube.apply", "reconcile", "status", "sweep"] as const) {
      expect(opAllowed(op, { mode: "pre_genesis" })).toBe(true);
      expect(opAllowed(op, { mode: "post_genesis", genesis_hash: G })).toBe(true);
    }
  });
});

describe("what the authority listing shows", () => {
  const reader = (objects: Record<string, Uint8Array>, fail = false): AuthorityReader => ({
    listKeys(prefix) {
      if (fail) return Promise.reject(new Error("AccessDenied"));
      return Promise.resolve(Object.keys(objects).filter((k) => k.startsWith(prefix)));
    },
    get(key) {
      return Promise.resolve(objects[key] ?? null);
    },
  });

  it("names position 0 by the hash of its stored bytes and the bucket genesis signed", async () => {
    const L = new Ledger();
    const g = L.genesis([newKey(keeperId(1))]);
    const listing = await authorityListing(reader({ "r/000000000000.json": new Uint8Array(g.raw) }));
    expect(listing).toEqual({ read: true, genesis: { hash: g.hash, authority_bucket: L.bucket } });
  });

  it("shows no genesis on an empty bucket, and reads as unreadable on an error or a position 0 that is no genesis", async () => {
    expect(await authorityListing(reader({}))).toEqual({ read: true, genesis: null });
    expect(await authorityListing(reader({}, true))).toEqual({ read: false });
    const junk = new TextEncoder().encode('{"v":2,"seq":0,"body_c14n":"{}"}');
    expect(await authorityListing(reader({ "r/000000000000.json": junk }))).toEqual({
      read: false,
      refusal: "not_genesis",
    });
    // the mode says why the record at position 0 does not verify.
    expect(
      gateMode({ genesisHash: "", authorityBucket: "b-g01" }, { read: false, refusal: "seal_commitment_mismatch" }),
    ).toEqual({
      mode: "degraded",
      code: "GATE_FOLD_DEGRADED",
      detail: "the first signature does not verify (seal_commitment_mismatch)",
    });
  });
});
