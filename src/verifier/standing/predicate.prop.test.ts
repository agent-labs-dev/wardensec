import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { measure, parsePredicate, WDP1_LIMITS } from "../../standing/predicate-reader.js";
import { Rand } from "../../testing/rng.js";
import {
  evaluate,
  fieldValue,
  type Lit,
  WDP1_FIELDS,
  WDP1_IP_CLASSES,
  type Wdp1,
  type Wdp1Context,
  type Wdp1Field,
} from "./predicate.js";

// (WDP1;: a profile of WDC1). Properties over generated predicates and records: validation is total and closed,
// evaluation is pure, total and deterministic, a missing or non-ASCII field never matches, nothing folds case or
// matches a substring, and the limits hold exactly at their edges.

const RUNS = 400;
const FIELDS = Object.keys(WDP1_FIELDS) as Wdp1Field[];
const TEXTS = ["CreateAccessKey", "createaccesskey", "Create", "iam.amazonaws.com", "IAMUser", "AssumedRole", "2.0"];
const ACCOUNTS = ["111122223333", "444455556666"];
const ADDRESSES = ["203.0.113.9", "198.51.100.7", "10.0.0.1", "2001:db8::1", "AWS Internal"];

function litFor(r: Rand, f: Wdp1Field): Lit {
  switch (WDP1_FIELDS[f]) {
    case "bool":
      return r.chance(0.5);
    case "account":
      return r.pick(ACCOUNTS);
    case "address":
      return r.pick(ADDRESSES);
    case "ip_class":
      return r.pick(WDP1_IP_CLASSES);
    default:
      return r.pick(TEXTS);
  }
}

function genAtom(r: Rand): Wdp1 {
  const f = r.pick(FIELDS);
  const t = WDP1_FIELDS[f];
  const op = r.int(0, 5);
  if (op === 0) return { exists: f };
  if (op === 1) return { eq: [f, litFor(r, f)] };
  if (op === 2) return { ne: [f, litFor(r, f)] };
  if (op === 3) return { in: [f, [litFor(r, f), litFor(r, f)]] };
  if (op === 4 && t === "address") return { cidr_in: ["sourceIPAddress", ["203.0.113.0/24", "2001:db8::/32"]] };
  if (op === 5 && t === "account") return { account_in: [f, [r.pick(ACCOUNTS)]] };
  return { eq: [f, litFor(r, f)] };
}

function gen(r: Rand, depth = 1): Wdp1 {
  if (depth >= 3 || r.chance(0.4)) return genAtom(r);
  const k = r.int(0, 2);
  if (k === 0) return { not: gen(r, depth + 1) };
  const kids = Array.from({ length: r.int(1, 3) }, () => gen(r, depth + 1));
  return k === 1 ? { all: kids } : { any: kids };
}

function genRecord(r: Rand): Record<string, unknown> {
  const maybe = <T>(v: T): T | undefined => (r.chance(0.8) ? v : undefined);
  return {
    eventSource: maybe(r.pick(["iam.amazonaws.com", "s3.amazonaws.com"])),
    eventName: maybe(r.pick(TEXTS)),
    readOnly: maybe(r.pick([true, false, "true", "false", "yes"])),
    awsRegion: maybe("us-east-1"),
    recipientAccountId: maybe(r.pick(ACCOUNTS)),
    sourceIPAddress: maybe(r.pick(ADDRESSES)),
    userIdentity: maybe({
      type: maybe(r.pick(["IAMUser", "AssumedRole", "iamuser"])),
      accountId: maybe(r.pick(ACCOUNTS)),
      arn: maybe(`arn:aws:iam::${r.pick(ACCOUNTS)}:user/alice`),
      sessionContext: maybe({ ec2RoleDelivery: maybe("2.0"), attributes: { mfaAuthenticated: maybe("true") } }),
    }),
  };
}

function genCtx(r: Rand): Wdp1Context {
  return { ip_class: r.pick([...WDP1_IP_CLASSES, "known_bad", "unavailable"] as const) };
}

function genJunk(r: Rand, depth = 0): unknown {
  const k = r.int(0, 9);
  if (depth > 6 || k === 0) return r.pick([null, 1, -0, Number.NaN, "x", true, "\u0000", ""]);
  if (k <= 3) return Array.from({ length: r.int(0, 3) }, () => genJunk(r, depth + 1));
  const ops = ["all", "any", "not", "eq", "ne", "in", "exists", "cidr_in", "account_in", "lt", "regex", "__proto__"];
  const o: Record<string, unknown> = {};
  for (let i = r.int(0, 2); i >= 0; i--) o[r.pick(ops)] = genJunk(r, depth + 1);
  if (r.chance(0.3))
    return { [r.pick(ops)]: [r.pick([...FIELDS, "userAgent", "requestParameters.x"]), genJunk(r, depth + 1)] };
  return o;
}

describe("WDP1 validation", () => {
  it("accepts every generated predicate and returns it unchanged (the tree is what is signed)", () => {
    const r = new Rand(11);
    for (let i = 0; i < RUNS; i++) {
      const p = gen(r);
      const parsed = parsePredicate(JSON.parse(JSON.stringify(p)));
      expect(parsed).toEqual({ ok: true, predicate: p });
    }
  });

  it("is total over hostile JSON: a predicate or a closed refusal, never a throw", () => {
    const r = new Rand(12);
    for (let i = 0; i < RUNS * 5; i++) {
      const res = parsePredicate(genJunk(r));
      if (!res.ok) expect(["WDP_SCHEMA", "WDP_FIELD", "WDP_OP", "WDP_LIMIT"]).toContain(res.code);
    }
    const cyclic: Record<string, unknown> = {};
    cyclic.not = cyclic;
    expect(parsePredicate(cyclic).ok).toBe(false);
    let deep: unknown = { exists: "eventName" };
    for (let i = 0; i < 20_000; i++) deep = { not: deep };
    expect(parsePredicate(deep)).toMatchObject({ ok: false });
  });

  it("refuses fields outside the closed table, including every one the design leaves out", () => {
    for (const f of [
      "userAgent",
      "requestParameters.userName",
      "resources",
      "additionalEventData",
      "known_bad",
      "__proto__",
    ]) {
      expect(parsePredicate({ eq: [f, "x"] })).toMatchObject({ ok: false, code: "WDP_FIELD" });
    }
    expect(parsePredicate({ eq: ["ip_class", "known_bad"] })).toMatchObject({ ok: false, code: "WDP_SCHEMA" });
  });

  it("refuses an operator outside the profile or on a field of the wrong type", () => {
    expect(parsePredicate({ lt: ["eventName", 3] })).toMatchObject({ ok: false, code: "WDP_SCHEMA" });
    expect(parsePredicate({ regex: ["eventName", ".*"] })).toMatchObject({ ok: false, code: "WDP_SCHEMA" });
    expect(parsePredicate({ cidr_in: ["eventName", ["10.0.0.0/8"]] })).toMatchObject({ ok: false, code: "WDP_OP" });
    expect(parsePredicate({ account_in: ["eventName", ["111122223333"]] })).toMatchObject({
      ok: false,
      code: "WDP_OP",
    });
    expect(parsePredicate({ eq: ["readOnly", "true"] })).toMatchObject({ ok: false, code: "WDP_OP" });
    expect(parsePredicate({ eq: ["eventName", true] })).toMatchObject({ ok: false, code: "WDP_OP" });
    expect(parsePredicate({ eq: ["eventName", "café"] })).toMatchObject({ ok: false, code: "WDP_SCHEMA" });
    expect(parsePredicate({ eq: ["eventName", "x"], ne: ["eventName", "y"] })).toMatchObject({ code: "WDP_SCHEMA" });
    expect(parsePredicate({ cidr_in: ["sourceIPAddress", ["203.0.113.9"]] })).toMatchObject({ code: "WDP_SCHEMA" });
    expect(parsePredicate({ account_in: ["recipientAccountId", ["12345"]] })).toMatchObject({ code: "WDP_SCHEMA" });
    expect(parsePredicate(Object.assign(Object.create({ x: 1 }), { exists: "eventName" }))).toMatchObject({
      code: "WDP_SCHEMA",
    });
  });

  it("holds every limit exactly at its edge", () => {
    const atom: Wdp1 = { exists: "eventName" };
    const nest = (d: number): unknown => (d === 1 ? atom : { not: nest(d - 1) });
    expect(parsePredicate(nest(WDP1_LIMITS.depth)).ok).toBe(true);
    expect(parsePredicate(nest(WDP1_LIMITS.depth + 1))).toMatchObject({ ok: false, code: "WDP_LIMIT" });
    const wide = (n: number) => ({ any: Array.from({ length: n }, () => atom) });
    expect(parsePredicate(wide(WDP1_LIMITS.children)).ok).toBe(true);
    expect(parsePredicate(wide(WDP1_LIMITS.children + 1))).toMatchObject({ code: "WDP_LIMIT" });
    // 1 + 4 × (1 + 15) = 65 nodes at depth 3.
    const many = { all: Array.from({ length: 4 }, () => wide(15)) };
    expect(measure(many as Wdp1)).toEqual({ nodes: 65, depth: 3 });
    expect(parsePredicate(many)).toMatchObject({ code: "WDP_LIMIT" });
    const lits = (n: number) => ({ in: ["eventName", Array.from({ length: n }, (_, i) => `E${i}`)] });
    expect(parsePredicate(lits(WDP1_LIMITS.in)).ok).toBe(true);
    expect(parsePredicate(lits(WDP1_LIMITS.in + 1))).toMatchObject({ code: "WDP_LIMIT" });
    const cidrs = (n: number) => ({
      cidr_in: ["sourceIPAddress", Array.from({ length: n }, (_, i) => `10.${i}.0.0/16`)],
    });
    expect(parsePredicate(cidrs(WDP1_LIMITS.cidrs)).ok).toBe(true);
    expect(parsePredicate(cidrs(WDP1_LIMITS.cidrs + 1))).toMatchObject({ code: "WDP_LIMIT" });
    expect(parsePredicate({ eq: ["eventName", "x".repeat(WDP1_LIMITS.literal + 1)] })).toMatchObject({
      code: "WDP_LIMIT",
    });
    const big = {
      any: Array.from({ length: 16 }, (_, i) => ({
        in: ["eventName", Array.from({ length: 64 }, () => `N${i}`.padEnd(40, "x"))],
      })),
    };
    expect(parsePredicate(big)).toMatchObject({ ok: false, code: "WDP_LIMIT", at: "$" });
  });
});

describe("WDP1 evaluation", () => {
  it("is total and deterministic over generated predicates, records and contexts", () => {
    const r = new Rand(21);
    for (let i = 0; i < RUNS; i++) {
      const p = gen(r);
      const rec = genRecord(r);
      const ctx = genCtx(r);
      const a = evaluate(p, rec, ctx);
      expect(typeof a).toBe("boolean");
      expect(evaluate(p, structuredClone(rec), { ...ctx })).toBe(a);
      expect(evaluate({ not: { not: p } }, rec, ctx)).toBe(a);
      expect(evaluate({ all: [p] }, rec, ctx)).toBe(a);
      expect(evaluate({ any: [p] }, rec, ctx)).toBe(a);
    }
  });

  it("all and any are monotone: an extra any-branch never removes a match, an extra all-branch never adds one", () => {
    const r = new Rand(22);
    for (let i = 0; i < RUNS; i++) {
      const p = gen(r);
      const q = gen(r);
      const rec = genRecord(r);
      const ctx = genCtx(r);
      if (evaluate(p, rec, ctx)) expect(evaluate({ any: [p, q] }, rec, ctx)).toBe(true);
      if (!evaluate(p, rec, ctx)) expect(evaluate({ all: [p, q] }, rec, ctx)).toBe(false);
    }
  });

  it("makes every atom on a missing field false", () => {
    const r = new Rand(23);
    for (let i = 0; i < RUNS; i++) {
      const atom = genAtom(r);
      const f = Object.values(atom)[0] as unknown[] | string as unknown;
      const name = (typeof f === "string" ? f : (f as unknown[])[0]) as Wdp1Field;
      const ctx: Wdp1Context = { ip_class: "unavailable" };
      expect(fieldValue({}, name, ctx)).toBeUndefined();
      expect(evaluate(atom, {}, ctx)).toBe(false);
    }
  });

  it("never matches a value outside printable ASCII, a case variant or a substring", () => {
    const ctx: Wdp1Context = { ip_class: "unknown" };
    expect(evaluate({ eq: ["eventName", "CreateAccessKey"] }, { eventName: "CreateAccessKey\u0000" }, ctx)).toBe(false);
    expect(evaluate({ exists: "eventName" }, { eventName: "CreаteAccessKey" }, ctx)).toBe(false);
    expect(evaluate({ ne: ["eventName", "x"] }, { eventName: "‮Create" }, ctx)).toBe(false);
    expect(evaluate({ eq: ["eventName", "CreateAccessKey"] }, { eventName: "createaccesskey" }, ctx)).toBe(false);
    expect(evaluate({ eq: ["eventName", "Create"] }, { eventName: "CreateAccessKey" }, ctx)).toBe(false);
    expect(evaluate({ in: ["eventName", ["Create"]] }, { eventName: "CreateAccessKey" }, ctx)).toBe(false);
  });

  it("reads own fields only, and the computed class only from the context", () => {
    const ctx: Wdp1Context = { ip_class: "tor_exit" };
    const rec = Object.create({ eventName: "CreateAccessKey" }) as Record<string, unknown>;
    expect(evaluate({ exists: "eventName" }, rec, ctx)).toBe(false);
    expect(evaluate({ eq: ["ip_class", "tor_exit"] }, { ip_class: "unknown" }, ctx)).toBe(true);
    expect(evaluate({ exists: "ip_class" }, {}, { ip_class: "known_bad" })).toBe(false);
    expect(evaluate({ exists: "ip_class" }, {}, { ip_class: "unavailable" })).toBe(false);
  });

  it("compares booleans as CloudTrail writes them, and addresses and accounts exactly", () => {
    const ctx: Wdp1Context = { ip_class: "unknown" };
    const mfa: Wdp1 = { eq: ["userIdentity.sessionContext.attributes.mfaAuthenticated", true] };
    expect(evaluate(mfa, { userIdentity: { sessionContext: { attributes: { mfaAuthenticated: "true" } } } }, ctx)).toBe(
      true,
    );
    expect(evaluate(mfa, { userIdentity: { sessionContext: { attributes: { mfaAuthenticated: "TRUE" } } } }, ctx)).toBe(
      false,
    );
    const net: Wdp1 = { cidr_in: ["sourceIPAddress", ["203.0.113.0/24", "2001:db8::/32"]] };
    expect(evaluate(net, { sourceIPAddress: "203.0.113.200" }, ctx)).toBe(true);
    expect(evaluate(net, { sourceIPAddress: "2001:db8:5::1" }, ctx)).toBe(true);
    expect(evaluate(net, { sourceIPAddress: "203.0.114.1" }, ctx)).toBe(false);
    expect(evaluate(net, { sourceIPAddress: "203.0.113.0/25" }, ctx)).toBe(false);
    expect(evaluate(net, { sourceIPAddress: "ec2.amazonaws.com" }, ctx)).toBe(false);
    const acct: Wdp1 = { account_in: ["recipientAccountId", ["111122223333"]] };
    expect(evaluate(acct, { recipientAccountId: "111122223333" }, ctx)).toBe(true);
    expect(evaluate(acct, { recipientAccountId: "111122223333 " }, ctx)).toBe(false);
  });
});

describe("WDP1 module", () => {
  it("is package-free: no zod, no regex or substring operator in the language", () => {
    const text = readFileSync(join(__dirname, "predicate.ts"), "utf8");
    for (const m of text.matchAll(/from\s+"([^"]+)"/g)) {
      expect(m[1] as string, m[1]).toMatch(/^(\.\.\/actions\/ipset\.js|\.\.\/\.\.\/model\/event\.js)$/);
    }
    expect(text).not.toMatch(/new RegExp|\.includes\(p\.|startsWith\(p\.|toLowerCase|toUpperCase/);
  });
});
