import { describe, expect, it } from "vitest";
import { AcctHandle, Handle, ResHandle, StrHandle, UserHandle } from "../model/index.js";
import { keyedHasher, seededRng } from "./__fixtures__/ctx.js";
import { HandleTable, withRekey } from "./handles.js";

describe("HandleTable", () => {
  it("issues schema-valid handles and round-trips through the side table", () => {
    const t = new HandleTable({ rng: seededRng(7) });
    const res = t.resource("arn:aws:iam::123456789012:role/deploy");
    const user = t.principal("arn:aws:iam::123456789012:user/alice");
    const str = t.string(`ci${String.fromCodePoint(0x200b)}-deployer`);
    const acct = t.account("123456789012");
    expect(ResHandle.safeParse(res).success).toBe(true);
    expect(UserHandle.safeParse(user).success).toBe(true);
    expect(StrHandle.safeParse(str).success).toBe(true);
    expect(AcctHandle.safeParse(acct).success).toBe(true);
    expect(Handle.safeParse(str).success).toBe(true);
    expect(t.expand(res)).toMatchObject({ kind: "resource", text: "arn:aws:iam::123456789012:role/deploy" });
    expect(t.expand(user)?.kind).toBe("principal");
    // Quarantined on the way in: the zero-width space never reaches the table.
    expect(t.expand(str)).toMatchObject({ kind: "string", text: "ci-deployer" });
    // The display name is made from the raw value: the zero-width space is shown as a marker, never dropped.
    expect(t.expand(str)?.display.text).toBe("ci\u27E6zero-width\u27E7-deployer");
    expect(t.expand(acct)).toMatchObject({ kind: "account", text: "123456789012" });
    expect(t.has(str)).toBe(true);
    expect(t.size).toBe(4);
  });

  it("maps the same raw value to the same handle within a run and distinct values to distinct handles", () => {
    const t = new HandleTable({ rng: seededRng(3) });
    expect(t.string("owner")).toBe(t.string("owner"));
    expect(t.resource("x")).not.toBe(t.resource("y"));
    // Kinds are separate namespaces: the same text as a resource and as a string are different handles.
    expect(t.resource("same")).not.toBe(t.string("same"));
    expect(t.account("111111111111")).not.toBe(t.account("222222222222"));
    expect(t.account("111111111111")).toBe(t.account("111111111111"));
  });

  it("numbers are per-run random, not sequential", () => {
    const a = new HandleTable({ rng: seededRng(11) });
    const b = new HandleTable({ rng: seededRng(12) });
    const seqA = ["p", "q", "r"].map((v) => a.string(v));
    const seqB = ["p", "q", "r"].map((v) => b.string(v));
    expect(seqA).not.toEqual(seqB);
    const nums = seqA.map((h) => Number(h.slice(4)));
    expect(nums).not.toEqual([1, 2, 3]);
    expect(new Set(nums).size).toBe(3);
  });

  it("unknown handles do not expand and never exist (G7)", () => {
    const t = new HandleTable({ rng: seededRng(1) });
    expect(t.has("STR#0001")).toBe(false);
    expect(t.expand("res-1")).toBeUndefined();
  });

  it("a source that repeats one number still ends with a distinct handle per value", () => {
    const t = new HandleTable({ rng: () => 0 });
    const hs = ["a", "b", "c"].map((v) => t.resource(`arn:aws:iam::123456789012:role/${v}`));
    expect(new Set(hs).size).toBe(3);
    expect(hs.map((h) => t.expand(h)?.text)).toEqual(["a", "b", "c"].map((v) => `arn:aws:iam::123456789012:role/${v}`));
  });

  it("a taken number is drawn again before any step to the next free one", () => {
    const draws = [0, 0, 0.5];
    const t = new HandleTable({ rng: () => draws.shift() ?? 0 });
    expect(t.resource("first")).toBe("res-1");
    expect(t.resource("second")).toBe("res-501");
  });

  it("defaults to crypto randomness", () => {
    const t = new HandleTable();
    expect(StrHandle.safeParse(t.string("v")).success).toBe(true);
  });
});

describe("withRekey", () => {
  it("records prev -> current for every value hashed under the new key", () => {
    const current = keyedHasher("new");
    const prev = keyedHasher("old");
    const { keyed, rekey } = withRekey(current, prev);
    const h = keyed("arn:aws:iam::123456789012:role/x");
    expect(h).toBe(current("arn:aws:iam::123456789012:role/x"));
    expect(rekey.get(prev("arn:aws:iam::123456789012:role/x"))).toBe(h);
    expect(rekey.size).toBe(1);
  });

  it("detaches a map that keeps what was recorded and takes nothing more from the hasher it came from", () => {
    const [current, prev] = [keyedHasher("new"), keyedHasher("old")];
    const before = withRekey(current, prev);
    before.keyed("early");
    const after = before.detach();
    expect(before.keyed("late")).toBe(current("late"));
    after.keyed("later step");
    expect([...after.rekey.keys()]).toEqual([prev("early"), prev("later step")]);
    expect([...before.rekey.keys()]).toEqual([prev("early"), prev("late")]);
  });
});
