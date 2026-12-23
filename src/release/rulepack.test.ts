import { describe, expect, it } from "vitest";
import { readPack } from "../authority/kernel/packdelta.js";
import { rule } from "../rules/custom/__fixtures__/estate.js";
import { FIELDS_SHA256 } from "../rules/custom/fields.js";
import type { PackRule } from "../rules/custom/types.js";
import {
  compareRelease,
  type PackLine,
  RULEPACK_CTX,
  type RulePack,
  readRulePack,
  rulePackBytes,
  rulePackLine,
  rulePackSha256,
} from "./rulepack.js";

// The signed rule pack. The index line binds the pack's bytes by hash; the pack is read strictly, against that line and
// the release that would run it.

const NO_VERSIONING = rule(
  { over: "asset", kind: "s3.bucket", where: { ne: ["Versioning.Status", "Enabled"] } },
  { id: "P-001" as never, severity: "high" as never, title: "Buckets without versioning" },
) as unknown as PackRule;
const OPEN_KEY = rule(
  { over: "asset", kind: "iam.access_key", where: { eq: ["Status", "Active"] } },
  { id: "P-002" as never, severity: "critical" as never, title: "Active keys" },
) as unknown as PackRule;

function pack(over: Partial<RulePack> = {}): RulePack {
  return {
    v: 1,
    ctx: RULEPACK_CTX,
    serial: 4,
    issued: "2026-10-20T06:00:00Z",
    min_release: "1.0.0",
    fields_sha256: FIELDS_SHA256,
    rules: [NO_VERSIONING, OPEN_KEY],
    changes: [
      {
        id: "P-001",
        change: "added",
        words: "Finds buckets that keep no old versions.",
        why: "A deleted object cannot come back.",
        techniques: ["T1485"],
      },
      { id: "P-009", change: "retired", words: "Dropped the old key check.", why: "P-002 covers it.", techniques: [] },
    ],
    ...over,
  };
}

const lineOf = (p: RulePack): PackLine => {
  const bytes = rulePackBytes(p);
  return { serial: p.serial, sha256: rulePackSha256(bytes), issued: p.issued };
};

describe("a pack read against its index line", () => {
  it("reads when the bytes are the line's bytes, and the line text is the grammar's", () => {
    const p = pack();
    const bytes = rulePackBytes(p);
    const r = readRulePack(bytes, lineOf(p), "1.0.0");
    expect(r.ok).toBe(true);
    expect(rulePackLine(p, bytes)).toBe(`rulepack 4 ${rulePackSha256(bytes)} 2026-10-20T06:00:00Z`);
  });

  it("is the same pack the kernel reads to class an adoption", () => {
    const p = pack();
    const facts = readPack({ serial: p.serial, sha256: lineOf(p).sha256 }, rulePackBytes(p));
    expect(facts?.rules.get("P-002")?.severity).toBe("critical");
    expect([...(facts?.rules.keys() ?? [])]).toEqual(["P-001", "P-002"]);
  });

  it("refuses bytes that are not the ones the line hashes", () => {
    const p = pack();
    const other = rulePackBytes(pack({ serial: 5 }));
    expect(readRulePack(other, lineOf(p), "1.0.0")).toEqual({ ok: false, code: "RULEPACK_HASH" });
  });

  it("refuses a pack whose minimum release is newer than the running one", () => {
    const p = pack({ min_release: "1.2.0" });
    expect(readRulePack(rulePackBytes(p), lineOf(p), "1.1.9")).toEqual({ ok: false, code: "RULEPACK_TOO_NEW" });
    expect(readRulePack(rulePackBytes(p), lineOf(p), "1.2.0").ok).toBe(true);
    expect(readRulePack(rulePackBytes(p), lineOf(p), "v1.3.0").ok).toBe(true);
  });

  it("refuses a never-quiet flag, a code rule's id and any key the record does not name", () => {
    const flagged = { ...pack(), rules: [{ ...NO_VERSIONING, never_quiet: true }] };
    const asBytes = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));
    for (const bad of [
      flagged,
      { ...pack(), rules: [{ ...NO_VERSIONING, id: "V-002" }] },
      { ...pack(), rules: [{ ...NO_VERSIONING, id: "LR-01" }] },
      { ...pack(), rules: [{ ...NO_VERSIONING, id: "CR-001" }] },
      { ...pack(), status: "live" },
    ]) {
      const bytes = asBytes(bad);
      const line = { serial: 4, sha256: rulePackSha256(bytes), issued: "2026-10-20T06:00:00Z" };
      expect(readRulePack(bytes, line, "1.0.0"), JSON.stringify(bad).slice(0, 40)).toEqual({
        ok: false,
        code: "RULEPACK_FORMAT",
      });
    }
  });

  it("refuses a serial or an issue time other than the line's, and a reading that is not canonical", () => {
    const p = pack();
    const bytes = rulePackBytes(p);
    const sha = rulePackSha256(bytes);
    expect(readRulePack(bytes, { serial: 5, sha256: sha, issued: p.issued }, "1.0.0").ok).toBe(false);
    expect(readRulePack(bytes, { serial: 4, sha256: sha, issued: "2026-10-21T06:00:00Z" }, "1.0.0")).toEqual({
      ok: false,
      code: "RULEPACK_ISSUED",
    });
    const spaced = new TextEncoder().encode(` ${new TextDecoder().decode(bytes)}`);
    expect(readRulePack(spaced, { serial: 4, sha256: rulePackSha256(spaced), issued: p.issued }, "1.0.0")).toEqual({
      ok: false,
      code: "RULEPACK_NOT_CANONICAL",
    });
  });

  it("refuses a repeated rule id and a changelog entry for a rule the pack neither holds nor retires", () => {
    const dup = pack({ rules: [NO_VERSIONING, NO_VERSIONING] });
    expect(readRulePack(rulePackBytes(dup), lineOf(dup), "1.0.0")).toEqual({ ok: false, code: "RULEPACK_DUPLICATE" });
    const orphan = pack({ changes: [{ id: "P-777", change: "added", words: "x", why: "y", techniques: [] }] });
    expect(readRulePack(rulePackBytes(orphan), lineOf(orphan), "1.0.0")).toEqual({
      ok: false,
      code: "RULEPACK_CHANGES",
    });
    const held = pack({ changes: [{ id: "P-001", change: "retired", words: "x", why: "y", techniques: [] }] });
    expect(readRulePack(rulePackBytes(held), lineOf(held), "1.0.0")).toEqual({ ok: false, code: "RULEPACK_CHANGES" });
  });

  it("orders releases by their numbers, a pre-release below its release", () => {
    expect(compareRelease("1.2.0", "1.10.0")).toBeLessThan(0);
    expect(compareRelease("v2.0.0", "1.99.99")).toBeGreaterThan(0);
    expect(compareRelease("1.0.0-rc.1", "1.0.0")).toBeLessThan(0);
    expect(compareRelease("1.0.0", "v1.0.0")).toBe(0);
  });
});
