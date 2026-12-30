import { describe, expect, it } from "vitest";
import { B, BUILT_IN, Bucket, indexText, release, stock } from "../../gate/__fixtures__/stocked.js";
import { Finding } from "../../model/finding.js";
import { ruleStatuses } from "../../policy/shadow.js";
import { INDEX_NAMESPACE } from "../../release/index.js";
import { sha256Hex } from "../../release/root.js";
import {
  type LineStanding,
  RULEPACK_CTX,
  type RulePack,
  readRulePack,
  rulePackBytes,
  rulePackSha256,
} from "../../release/rulepack.js";
import { loadVendorPack, readStockedPacks } from "../../run/vendor-pack.js";
import { ctxWith } from "./__fixtures__/ctx.js";
import { bucket, instance, keyed, rule } from "./__fixtures__/estate.js";
import { customBoardFinding } from "./effective.js";
import { runCustomRules } from "./engine.js";
import { FIELDS_SHA256 } from "./fields.js";
import { foldByFingerprint, loadPack, type PackEvidence } from "./pack-load.js";
import type { PackRule } from "./types.js";

// what the scanner runs from a vendor rule pack. Only a pack that is the effective policy value, that the verified
// index carries, whose bytes are that line's and whose minimum release the running release meets. A withdrawn pack runs
// on.

const NO_VERSIONING = rule(
  { over: "asset", kind: "s3.bucket", where: { ne: ["Versioning.Status", "Enabled"] } },
  { id: "P-001" as never, severity: "high" as never, title: "Buckets without versioning" },
) as unknown as PackRule;

const PACK: RulePack = {
  v: 1,
  ctx: RULEPACK_CTX,
  serial: 3,
  issued: "2026-10-20T06:00:00Z",
  min_release: "1.0.0",
  fields_sha256: FIELDS_SHA256,
  rules: [NO_VERSIONING],
  changes: [
    {
      id: "P-001",
      change: "added",
      words: "Finds buckets without versions.",
      why: "Deletes cannot be undone.",
      techniques: [],
    },
  ],
};
const BYTES = rulePackBytes(PACK);
const SHA = rulePackSha256(BYTES);

function evidence(over: Partial<PackEvidence> & { standing?: LineStanding } = {}): PackEvidence {
  const { standing = "listed", ...rest } = over;
  return {
    effective: { serial: 3, sha256: SHA },
    line: { serial: 3, sha256: SHA, issued: PACK.issued, standing },
    bytes: BYTES,
    ...rest,
  };
}

const estate = () => [
  instance(1, { tokens: "optional" }),
  bucket(1, { versioning: "Suspended" }),
  bucket(2, { versioning: "Enabled" }),
];

function evaluate(load: ReturnType<typeof loadPack>) {
  const ctx = ctxWith(estate());
  return runCustomRules({
    snapshot: ctx.snapshot,
    coverage: ctx.coverage,
    now: ctx.clock.now,
    hub_account: ctx.run.hub_account,
    keyed,
    pack: load.kind === "loaded" ? load.entries : [],
    custom: [],
  });
}

describe("loading a pack for the scanner", () => {
  it("runs nothing when no pack is the effective policy value", () => {
    expect(loadPack(evidence({ effective: null }), "1.0.0", readRulePack)).toEqual({ kind: "none" });
  });

  it("never evaluates a pack the index does not carry, or carries with another hash", () => {
    const unsigned = loadPack(evidence({ line: null }), "1.0.0", readRulePack);
    expect(unsigned).toEqual({ kind: "refused", code: "PACK_UNSIGNED" });
    expect(evaluate(unsigned).pack.evaluated).toEqual([]);
    const other = loadPack(evidence({ effective: { serial: 3, sha256: "0".repeat(64) } }), "1.0.0", readRulePack);
    expect(other).toEqual({ kind: "refused", code: "PACK_LINE_MISMATCH" });
    expect(loadPack(evidence({ effective: { serial: 2, sha256: SHA } }), "1.0.0", readRulePack)).toEqual({
      kind: "refused",
      code: "PACK_LINE_MISMATCH",
    });
  });

  it("never evaluates a pack that is not stocked, tampered with, or newer than the running release", () => {
    expect(loadPack(evidence({ bytes: null }), "1.0.0", readRulePack)).toEqual({
      kind: "refused",
      code: "PACK_NOT_STOCKED",
    });
    const tampered = new Uint8Array(BYTES);
    tampered[10] = (tampered[10] ?? 0) ^ 1;
    expect(loadPack(evidence({ bytes: tampered }), "1.0.0", readRulePack)).toMatchObject({ kind: "refused" });
    const newer = rulePackBytes({ ...PACK, min_release: "2.0.0" });
    const sha = rulePackSha256(newer);
    const tooNew = loadPack(
      {
        effective: { serial: 3, sha256: sha },
        line: { serial: 3, sha256: sha, issued: PACK.issued, standing: "listed" },
        bytes: newer,
      },
      "1.9.9",
      readRulePack,
    );
    expect(tooNew).toEqual({ kind: "refused", code: "RULEPACK_TOO_NEW" });
    expect(evaluate(tooNew).findings).toEqual([]);
  });

  it("evaluates a pack that verifies, with its findings marked as the pack's", () => {
    const load = loadPack(evidence(), "1.0.0", readRulePack);
    expect(load.kind).toBe("loaded");
    if (load.kind !== "loaded") return;
    expect(load.withdrawn).toBe(false);
    const r = evaluate(load);
    expect(r.pack.evaluated).toEqual(["P-001"]);
    expect(r.findings.map((f) => [f.provenance, f.rule_id, f.severity, f.enabled_by])).toEqual([
      ["pack", "P-001", "high", SHA],
    ]);
  });

  it("keeps evaluating a withdrawn or revoked pack, marked withdrawn, until the signed change makes another pack effective", () => {
    for (const standing of ["withdrawn", "revoked"] as const) {
      const load = loadPack(evidence({ standing }), "1.0.0", readRulePack);
      expect(load.kind, standing).toBe("loaded");
      if (load.kind !== "loaded") continue;
      expect(load.withdrawn, standing).toBe(true);
      expect(
        evaluate(load).findings.map((f) => f.rule_id),
        standing,
      ).toEqual(["P-001"]);
    }
    // The signed change effective: the policy value names no pack, and nothing of it runs.
    expect(loadPack(evidence({ standing: "withdrawn", effective: null }), "1.0.0", readRulePack)).toEqual({
      kind: "none",
    });
  });

  it("starts each pack rule new to the install in shadow, through the shadow ledger the rules already use", () => {
    const load = loadPack(evidence(), "1.0.0", readRulePack);
    if (load.kind !== "loaded") throw new Error("not loaded");
    const out = ruleStatuses({
      previous: {},
      bootstrap: false,
      rulesSeen: new Set(["V-002"]),
      evaluated: load.entries.map((e) => (e.body as PackRule).id),
      exempt: new Set(),
      marks: [],
      policy: { shadow_days: 7, precision_bar: 0.8, min_reviews: 3, overrides: {} },
      now: "2026-10-23T00:00:00Z",
    });
    expect(out.statuses["P-001"]).toMatchObject({ status: "shadow", because: "introduced" });
  });
});

describe("a pack rule that graduated into code", () => {
  it("runs in both places and folds into one finding by fingerprint", () => {
    const load = loadPack(evidence(), "1.0.0", readRulePack);
    if (load.kind !== "loaded") throw new Error("not loaded");
    const pack = evaluate(load).findings;
    expect(pack).toHaveLength(1);
    // The code rule keeps the pack rule's fingerprint, so the one record raised twice is one finding.
    const folded = foldByFingerprint([pack[0]?.fingerprint ?? ""], pack);
    expect(folded).toEqual({ kept: [], folded: 1 });
    const other = foldByFingerprint(["f".repeat(64)], pack);
    expect(other.kept).toEqual(pack);
    expect(other.folded).toBe(0);
  });
});

// the pack as a release delivers it. The release carries `rulepack.json`; the index stocked with it, verified from the
// built-in root under the release keys' threshold, carries the pack's line. Only then is it run.
describe("a pack delivered in a stocked release", () => {
  const LINE = `rulepack 3 ${SHA} ${PACK.issued}`;
  const EFFECTIVE = { serial: 3, sha256: SHA };
  function stocked(o: { pack?: Uint8Array | null; lines?: string[] } = {}) {
    const bucket = new Bucket();
    const r = release(o.pack === null ? {} : { pack: o.pack ?? BYTES });
    const chain = stock(bucket, r, [indexText({ serial: 1, releases: [r], rulepacks: o.lines ?? [LINE] })]);
    const read = () =>
      readStockedPacks({
        release_sha256: r.sha,
        builtInRoot: BUILT_IN,
        get: (key) => bucket.get(key),
        allowTestRoots: true,
      });
    return { bucket, r, chain, read };
  }

  it("loads a fixture release's signed pack, runs its rules as the pack's, and starts each new one in shadow", async () => {
    const s = await stocked().read();
    expect(s?.body?.sha256).toBe(SHA);
    expect(s?.index?.rulepacks.map((p) => p.line)).toEqual([LINE]);
    const load = loadVendorPack(s, EFFECTIVE);
    expect(load).toMatchObject({ kind: "loaded", sha256: SHA, withdrawn: false });
    const r = evaluate(load);
    expect(r.pack.evaluated).toEqual(["P-001"]);
    // The finding reaches the board as the pack rule's, under its P-nnn id, and reads as a board finding.
    const ctx = ctxWith(estate());
    const cf = r.findings[0];
    if (cf === undefined || load.kind !== "loaded") throw new Error("no pack finding");
    const board = customBoardFinding(cf, load.entries, ctx.snapshot, ctx.clock.now);
    expect(board?.rule_id).toBe("P-001");
    expect(Finding.safeParse(board).success).toBe(true);
    const out = ruleStatuses({
      previous: {},
      bootstrap: false,
      rulesSeen: new Set(["V-002"]),
      evaluated: [...r.pack.evaluated],
      exempt: new Set(),
      marks: [],
      policy: { shadow_days: 7, precision_bar: 0.8, min_reviews: 3, overrides: {} },
      now: "2026-10-23T00:00:00Z",
    });
    expect(out.statuses["P-001"]).toMatchObject({ status: "shadow", because: "introduced" });
  });

  it("reads the pack past an older stocked index short of its signatures, and never one only that index signs", async () => {
    const packs = (older: string[], newest: string[]) => {
      const bucket = new Bucket();
      const r = release({ pack: BYTES });
      const first = indexText({ serial: 1, releases: [r], rulepacks: older });
      const second = indexText({ serial: 2, prev: sha256Hex(first), releases: [r], rulepacks: newest });
      stock(bucket, r, [first, second]);
      // Only one release key's signature over the older index is left, as when a newer root distrusts the other.
      const key = `stock/${r.sha}.txt`;
      const lost = sha256Hex(Buffer.from(B?.sign(first, INDEX_NAMESPACE, { counter: 1 }) ?? ""));
      const text = Buffer.from(bucket.objects.get(key) as Uint8Array).toString("utf8");
      expect(text).toContain(lost);
      const left = text.split("\n").filter((l) => !l.includes(lost));
      bucket.objects.set(key, new TextEncoder().encode(left.join("\n")));
      return readStockedPacks({
        release_sha256: r.sha,
        builtInRoot: BUILT_IN,
        get: (k) => bucket.get(k),
        allowTestRoots: true,
      });
    };
    expect(loadVendorPack(await packs([], [LINE]), EFFECTIVE)).toMatchObject({ kind: "loaded", sha256: SHA });
    expect(await packs([LINE], [])).toBeNull();
  });

  it("never evaluates a pack the stocked index does not sign, or one it signs with another hash", async () => {
    const unsigned = loadVendorPack(await stocked({ lines: [] }).read(), EFFECTIVE);
    expect(unsigned).toEqual({ kind: "refused", code: "PACK_UNSIGNED" });
    expect(evaluate(unsigned).pack.evaluated).toEqual([]);
    const other = await stocked({ lines: [`rulepack 3 ${"0".repeat(64)} ${PACK.issued}`] }).read();
    expect(loadVendorPack(other, EFFECTIVE)).toEqual({ kind: "refused", code: "PACK_LINE_MISMATCH" });
  });

  it("never evaluates a pack when the index or the release does not verify, or the release carries no body", async () => {
    // An index whose stocked bytes are not the ones its hash names: nothing of the release's packs is read.
    const t = stocked();
    t.bucket.objects.set(`sha256/${t.chain[0]}`, new TextEncoder().encode("wardensec-index 1\n"));
    const broken = await t.read();
    expect(broken).toBeNull();
    expect(loadVendorPack(broken, EFFECTIVE)).toEqual({ kind: "refused", code: "PACK_UNSIGNED" });
    // A release that does not verify under the production roots (the fixture's are test roots).
    const s = stocked();
    expect(
      await readStockedPacks({ release_sha256: s.r.sha, builtInRoot: BUILT_IN, get: (k) => s.bucket.get(k) }),
    ).toBeNull();
    // The index signs the pack, but the release carries none: not stocked, never another pack's bytes.
    expect(loadVendorPack(await stocked({ pack: null }).read(), EFFECTIVE)).toEqual({
      kind: "refused",
      code: "PACK_NOT_STOCKED",
    });
  });

  it("takes an earlier release's body from the trust facts only under the index line's hash (review v1-38b)", async () => {
    const none = await stocked({ pack: null }).read();
    // The body the trust facts hold under the line's sha256 is loaded; bytes held under that name that do not hash to
    // it, or a body under another name, never are.
    expect(loadVendorPack(none, EFFECTIVE, (sha) => (sha === SHA ? BYTES : null))).toMatchObject({
      kind: "loaded",
      sha256: SHA,
    });
    const forged = new TextEncoder().encode("{}");
    expect(loadVendorPack(none, EFFECTIVE, (sha) => (sha === SHA ? forged : null))).toEqual({
      kind: "refused",
      code: "PACK_NOT_STOCKED",
    });
    expect(loadVendorPack(none, EFFECTIVE, () => null)).toEqual({ kind: "refused", code: "PACK_NOT_STOCKED" });
    // Unsigned stays unsigned whatever bodies are held.
    expect(loadVendorPack(await stocked({ lines: [] }).read(), EFFECTIVE, () => BYTES)).toEqual({
      kind: "refused",
      code: "PACK_UNSIGNED",
    });
  });

  it("keeps running a pack the stocked index has taken back, marked withdrawn", async () => {
    const bucket = new Bucket();
    const r = release({ pack: BYTES });
    stock(bucket, r, [indexText({ serial: 1, releases: [r], rulepacks: [LINE], packWithdraws: [3] })]);
    const s = await readStockedPacks({
      release_sha256: r.sha,
      builtInRoot: BUILT_IN,
      get: (k) => bucket.get(k),
      allowTestRoots: true,
    });
    expect(loadVendorPack(s, EFFECTIVE)).toMatchObject({ kind: "loaded", withdrawn: true });
  });
});
