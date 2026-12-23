import { describe, expect, it } from "vitest";
import { EID, manifest, PREV_RUN_ID, RUN_ID, SHA_A, SHA_B } from "./__fixtures__/samples.js";
import { chainHash, GENESIS_CHAIN_HASH, SnapshotManifest, stateKeys, statePrefix } from "./manifest.js";
import { sha256Hex } from "./primitives.js";

describe("SnapshotManifest", () => {
  it("parses a valid manifest", () => {
    expect(SnapshotManifest.parse(manifest())).toEqual(manifest());
  });

  it("computes the chain as sha256(prev || report || run_id)", () => {
    expect(chainHash(SHA_A, SHA_B, RUN_ID)).toBe(sha256Hex(`${SHA_A}${SHA_B}${RUN_ID}`));
    expect(GENESIS_CHAIN_HASH).toMatch(/^0{64}$/);
  });

  it("rejects a broken chain, an inverted clock and a baseline mismatch", () => {
    expect(SnapshotManifest.safeParse({ ...manifest(), chain_hash: SHA_A }).success).toBe(false);
    expect(SnapshotManifest.safeParse({ ...manifest(), finished: "2026-09-08T05:00:00Z" }).success).toBe(false);
    expect(SnapshotManifest.safeParse({ ...manifest(), baseline_status: "NONE" }).success).toBe(false);
    expect(SnapshotManifest.safeParse({ ...manifest(), baseline_run_id: null }).success).toBe(false);
    expect(SnapshotManifest.safeParse({ ...manifest(), packs: ["edge"] }).success).toBe(false);
    expect(SnapshotManifest.safeParse({ ...manifest(), state: "BOOTSTRAP" }).success).toBe(false);
  });

  it("defaults proxied_hosts for a manifest written before the field; refuses a bad host or a zero count", () => {
    const { proxied_hosts: _hosts, ...older } = manifest();
    expect(SnapshotManifest.parse(older).proxied_hosts).toEqual({});
    expect(SnapshotManifest.safeParse({ ...manifest(), proxied_hosts: { "Bad Host": 1 } }).success).toBe(false);
    expect(SnapshotManifest.safeParse({ ...manifest(), proxied_hosts: { "iam.amazonaws.com": 0 } }).success).toBe(
      false,
    );
  });

  it("names the runs it set aside, each once and each older than itself", () => {
    expect(SnapshotManifest.parse({ ...manifest(), set_aside: [PREV_RUN_ID] }).set_aside).toEqual([PREV_RUN_ID]);
    expect(SnapshotManifest.parse(manifest()).set_aside).toBeUndefined();
    expect(SnapshotManifest.safeParse({ ...manifest(), set_aside: [RUN_ID] }).success).toBe(false);
    expect(SnapshotManifest.safeParse({ ...manifest(), set_aside: ["01J9QZZZZZZZZZZZZZZZZZZZZZ"] }).success).toBe(
      false,
    );
    expect(SnapshotManifest.safeParse({ ...manifest(), set_aside: [PREV_RUN_ID, PREV_RUN_ID] }).success).toBe(false);
  });

  it("lays out state keys under wardensec/wardensec", () => {
    expect(statePrefix("wardensec")).toBe("wardensec/wardensec");
    expect(stateKeys.manifest("wardensec", RUN_ID)).toBe(`wardensec/wardensec/runs/${RUN_ID}.manifest.json`);
    expect(stateKeys.snapshot("sat-1", RUN_ID)).toBe(`wardensec/sat-1/snapshots/${RUN_ID}.json.gz`);
    expect(stateKeys.evidence("wardensec", RUN_ID, EID)).toBe(`wardensec/wardensec/evidence/${RUN_ID}/${EID}.json`);
    expect(stateKeys.ledgerHead("wardensec")).toBe("wardensec/wardensec/ledger/head.json");
  });
});
