import { describe, expect, it } from "vitest";
import { z } from "zod";
import {
  addIssue,
  Eid,
  FindingId,
  fingerprintKeyIdOf,
  Handle,
  IsoDateTime,
  JsonValue,
  Region,
  RunId,
  Sev,
  sevRank,
  sha256Hex,
  Tid,
  Token,
} from "./primitives.js";

describe("primitives", () => {
  it("orders severities info < low < medium < high < critical", () => {
    const ranks = Sev.options.map(sevRank);
    expect(ranks).toEqual([0, 1, 2, 3, 4]);
  });

  it("accepts well-formed identifiers", () => {
    expect(Eid.safeParse("e/9Qa2Ttz7Ab12").success).toBe(true);
    expect(Tid.safeParse("t/4b1c9e0a-1234-4abc-8def-0123456789ab").success).toBe(true);
    expect(FindingId.safeParse("f/6Yt3Bn9Kq2").success).toBe(true);
    expect(RunId.safeParse("01J9Q3ZK2M7HX8ABCDEFGHJKMN").success).toBe(true);
    expect(Region.safeParse("ap-southeast-2").success).toBe(true);
    expect(Region.safeParse("us-gov-west-1").success).toBe(true);
    expect(IsoDateTime.safeParse("2026-09-08T06:00:00Z").success).toBe(true);
    expect(Handle.safeParse("STR#0413").success).toBe(true);
    expect(Handle.safeParse("acct-A").success).toBe(true);
  });

  it("rejects malformed identifiers", () => {
    expect(Eid.safeParse("e/0OIl").success).toBe(false);
    expect(Tid.safeParse("t/not-a-uuid").success).toBe(false);
    expect(FindingId.safeParse("f/6Yt3Bn9K").success).toBe(false);
    expect(RunId.safeParse("01J9Q3ZK2M7HX8").success).toBe(false);
    expect(Region.safeParse("global").success).toBe(false);
    expect(IsoDateTime.safeParse("2026-09-08T06:00:00+02:00").success).toBe(false);
    expect(Token.safeParse("free text with spaces").success).toBe(false);
    expect(Handle.safeParse("user-x").success).toBe(false);
  });

  it("parses nested JSON values and rejects functions", () => {
    expect(JsonValue.safeParse({ a: [1, "x", null, { b: true }] }).success).toBe(true);
    expect(JsonValue.safeParse({ a: () => 1 }).success).toBe(false);
  });

  it("derives hashes deterministically", () => {
    expect(sha256Hex("wardensec")).toBe(sha256Hex("wardensec"));
    expect(sha256Hex("wardensec")).toMatch(/^[0-9a-f]{64}$/);
    expect(fingerprintKeyIdOf(Buffer.alloc(32, 1))).toMatch(/^[0-9a-f]{16}$/);
  });

  it("addIssue attaches a path and fails the parse", () => {
    const schema = z.object({ n: z.number() }).check((ctx) => {
      if (ctx.value.n < 0) addIssue(ctx, ["n"], "negative");
    });
    const r = schema.safeParse({ n: -1 });
    expect(r.success).toBe(false);
    if (!r.success) expect(r.error.issues[0]).toMatchObject({ path: ["n"], message: "negative" });
    expect(schema.safeParse({ n: 1 }).success).toBe(true);
  });
});
