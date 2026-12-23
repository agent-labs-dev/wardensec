import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import hybrid from "../../testing/__fixtures__/hybrid-licence.json" with { type: "json" };
import { type AwsInstant, fromLastModified } from "./clock.js";
import {
  decodeBase64url,
  LICENSE_PREFIX,
  type LicenseKey,
  type LicensePayload,
  type LicenseVerifyResult,
  MAX_LICENSE_BYTES,
  MAX_TERM_DAYS,
  PRODUCT_LICENSE_FAILURES,
  parseLicenseKeys,
  parseUtcTimestamp,
  signatureScalarIsCanonical,
  trimLicenseText,
  verifyLicense,
  WDL1_FAILURES,
  type Wdl1Failure,
} from "./license.js";
import { parseStrict } from "./strictjson.js";

// The WDL1 verifier against the vectors shared with the website. Both repositories commit the same bytes of
// wdl1-vectors.v1.json and pin the same SHA-256; each runs every vector through its own verifier and must give exactly
// the expected result. A change to the format changes the file, so the pin fails in both repositories until both are
// updated in the same review.

// The website's regenerated file, which adds the plan vectors for watch and defend-early.
const WDL1_VECTORS_SHA256 = "32e6e2d58e65b3770183cdcaa5bf04244f990ba4fd0bd10c8c3c1c2092c0bcd3";

const FIXTURE = new URL("./__fixtures__/wdl1-vectors.v1.json", import.meta.url);
const bytes = readFileSync(FIXTURE);

interface Vector {
  readonly name: string;
  readonly text: string;
  readonly key_set: string;
  readonly now: string;
  readonly expect:
    | { readonly ok: true; readonly payload: LicensePayload }
    | { readonly ok: false; readonly reason: string };
}
interface VectorFile {
  readonly format: string;
  readonly v: number;
  readonly reasons: readonly string[];
  readonly max_license_bytes: number;
  readonly max_term_days: number;
  readonly test_keys: readonly { kid: string; alg: string; public_key: string; seed_label: string }[];
  readonly key_sets: Readonly<Record<string, unknown>>;
  readonly vectors: readonly Vector[];
}

// The fixture is read with the kernel's own strict parser: it holds no duplicate key and no trailing data either.
const parsedFile = parseStrict(bytes.toString("utf8"));
if (!parsedFile.ok) throw new Error(`fixture is not strict JSON: ${parsedFile.fault}`);
const file = parsedFile.value as unknown as VectorFile;

function keySet(name: string): readonly LicenseKey[] {
  const r = parseLicenseKeys(file.key_sets[name]);
  if (!r.ok) throw new Error(`key set ${name} does not parse: ${r.fault} at ${r.index}`);
  return r.keys;
}

// A vector's instant. The shared vectors state it as text; the product takes it as an AwsInstant (clock.ts).
function instant(text: string): AwsInstant {
  const ms = parseUtcTimestamp(text);
  if (ms === null) throw new Error(`bad instant ${text}`);
  return ms as AwsInstant;
}

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
function testPrivateKey(seedLabel: string) {
  const seed = createHash("sha256").update(seedLabel, "utf8").digest();
  return createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]), format: "der", type: "pkcs8" });
}

describe("the shared vector file", () => {
  it("is the pinned file, byte for byte", () => {
    expect(createHash("sha256").update(bytes).digest("hex")).toBe(WDL1_VECTORS_SHA256);
  });

  it("is format WDL1, file version 1, with the same limits as the verifier", () => {
    expect(file.format).toBe(LICENSE_PREFIX);
    expect(file.v).toBe(1);
    expect(file.max_license_bytes).toBe(MAX_LICENSE_BYTES);
    expect(file.max_term_days).toBe(MAX_TERM_DAYS);
  });

  it("lists exactly the verifier's failure names, in the same order", () => {
    expect([...file.reasons]).toEqual([...WDL1_FAILURES]);
  });

  it("keeps the product-only reasons out of the shared list", () => {
    for (const r of PRODUCT_LICENSE_FAILURES) expect(file.reasons).not.toContain(r);
  });

  it("exercises every failure name at least once, and has passing vectors", () => {
    const seen = new Set(file.vectors.map((v) => (v.expect.ok ? "ok" : v.expect.reason)));
    for (const r of WDL1_FAILURES) expect(seen, r).toContain(r);
    expect(seen).toContain("ok");
  });

  it("names each vector once and only uses key sets it defines", () => {
    const names = file.vectors.map((v) => v.name);
    expect(new Set(names).size).toBe(names.length);
    for (const v of file.vectors) expect(Object.keys(file.key_sets), v.name).toContain(v.key_set);
  });

  it("derives each public test key from its public seed, under a test kid", () => {
    for (const k of file.test_keys) {
      expect(k.kid).toMatch(/^wd-test-[0-9]{16}$/);
      expect(k.alg).toBe("Ed25519");
      const x = createPublicKey(testPrivateKey(k.seed_label)).export({ format: "jwk" }).x;
      expect(x).toBe(k.public_key);
    }
  });

  it("holds only test keys in its key sets", () => {
    const testKeys = new Map(file.test_keys.map((k) => [k.kid, k.public_key]));
    for (const name of Object.keys(file.key_sets)) {
      for (const k of keySet(name)) expect(testKeys.get(k.kid), `${name} ${k.kid}`).toBe(k.public_key);
    }
  });
});

// The plans the website issues verify with the features the product reads. The format did not change: a plan is a
// free-text field, and only `features` turns anything on.
describe("the plan vectors", () => {
  const plans: Record<string, { plan: string; features: readonly string[] }> = {
    plan_watch: { plan: "watch", features: ["watch"] },
    plan_defend_early: { plan: "defend-early", features: ["watch", "defend"] },
    plan_community_retired: { plan: "community", features: ["watch"] },
  };

  it.each(Object.entries(plans))("%s verifies with its plan and features", (name, want) => {
    const v = file.vectors.find((x) => x.name === name);
    if (!v) throw new Error(`no vector ${name}`);
    const r = verifyLicense(v.text, keySet(v.key_set), instant(v.now));
    expect(r.ok, name).toBe(true);
    expect(r.payload?.plan).toBe(want.plan);
    expect(r.payload?.features).toEqual(want.features);
  });
});

describe("every shared vector", () => {
  it.each(file.vectors.map((v) => [v.name, v] as const))("%s", (_name, v) => {
    const result = verifyLicense(v.text, keySet(v.key_set), instant(v.now));
    if (v.expect.ok) {
      expect(result).toEqual({ ok: true, payload: v.expect.payload });
    } else {
      expect(result.ok).toBe(false);
      if (!result.ok) expect(result.reason).toBe(v.expect.reason);
    }
  });
});

describe("WDL2 with a paired issuer", () => {
  const at = instant("2026-10-05T12:00:00Z");
  const parsed = parseLicenseKeys([hybrid.key]);
  if (!parsed.ok) throw new Error("hybrid issuer fixture did not parse");
  const [prefix, body, classical, pqKid, postQuantum] = hybrid.initial.split(".") as [
    string,
    string,
    string,
    string,
    string,
  ];
  const changeFirst = (value: string) => `${value.startsWith("A") ? "B" : "A"}${value.slice(1)}`;
  const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  const reencode = (over: object) => Buffer.from(JSON.stringify({ ...payload, ...over })).toString("base64url");
  const envelope = (over: { body?: string; klass?: string; pq?: string; kid?: string } = {}) =>
    [prefix, over.body ?? body, over.klass ?? classical, over.kid ?? pqKid, over.pq ?? postQuantum].join(".");

  it("verifies the issued token and preserves its signed payload and validity window", () => {
    expect(verifyLicense(` \t${hybrid.initial}\r\n`, parsed.keys, at)).toEqual({ ok: true, payload });
    const expiry = fromLastModified(Date.parse(payload.expires_at));
    expect(verifyLicense(hybrid.initial, parsed.keys, expiry)).toEqual({ ok: false, reason: "expired", payload });
    expect(verifyLicense(envelope({ pq: changeFirst(postQuantum) }), parsed.keys, expiry)).toEqual({
      ok: false,
      reason: "bad_signature",
    });
  });

  const cases: readonly [string, string, Extract<LicenseVerifyResult, { ok: false }>["reason"]][] = [
    ["tampered payload", envelope({ body: reencode({ features: ["watch"] }) }), "bad_signature"],
    ["unsupported payload version", envelope({ body: reencode({ v: 2 }) }), "unsupported_version"],
    ["bad Ed25519 signature", envelope({ klass: changeFirst(classical) }), "bad_signature"],
    ["bad ML-DSA signature", envelope({ pq: changeFirst(postQuantum) }), "bad_signature"],
    ["short ML-DSA signature", envelope({ pq: "AA" }), "bad_signature_format"],
    ["unknown PQ key", envelope({ kid: "another-pq-key" }), "unknown_key"],
    ["truncated field count", [prefix, body, classical, pqKid].join("."), "malformed"],
    ["stripped post-quantum fields", [prefix, body, classical].join("."), "bad_prefix"],
    ["wrong prefix", ["WDL3", body, classical, pqKid, postQuantum].join("."), "malformed"],
    ["retagged as WDL1", ["WDL1", body, classical].join("."), "unknown_key"],
  ];
  it.each(cases)("refuses %s without disclosing a payload", (_name, text, reason) => {
    expect(verifyLicense(text, parsed.keys, at)).toEqual({ ok: false, reason });
  });

  it("requires the Ed25519 signature even when the envelope has its matching ML-DSA signature", () => {
    const other = keySet("one")[0];
    if (!other) throw new Error("missing legacy test key");
    const wrongEd = parseLicenseKeys([{ ...hybrid.key, public_key: other.public_key }]);
    expect(wrongEd.ok && verifyLicense(hybrid.initial, wrongEd.keys, at)).toEqual({
      ok: false,
      reason: "bad_signature",
    });
  });

  it("refuses the retagged classical half even when WDL1 trusts the same Ed25519 key", () => {
    const keys = parseLicenseKeys([{ ...hybrid.key, alg: "Ed25519" }]);
    if (!keys.ok) throw new Error("classical issuer fixture did not parse");
    expect(verifyLicense(`WDL1.${body}.${classical}`, keys.keys, at)).toEqual({ ok: false, reason: "bad_signature" });
  });

  it("requires an ML-DSA key in the paired issuer entry", () => {
    const edOnly = parseLicenseKeys([{ ...hybrid.key, alg: "Ed25519" }]);
    expect(edOnly.ok && verifyLicense(hybrid.initial, edOnly.keys, at)).toEqual({ ok: false, reason: "unknown_key" });
    for (const pq_public_key of [undefined, hybrid.key.public_key]) {
      expect(parseLicenseKeys([{ ...hybrid.key, pq_public_key }])).toEqual({
        ok: false,
        fault: "bad_public_key",
        index: 0,
      });
    }
  });

  it("verifies WDL1 with a mixed issuer list when the provider cannot load ML-DSA public keys", async () => {
    const legacy = file.vectors.find((v) => v.name === "valid_bound");
    if (!legacy?.expect.ok) throw new Error("missing valid WDL1 fixture");
    const classicalKeys = file.key_sets[legacy.key_set];
    if (!Array.isArray(classicalKeys)) throw new Error("missing WDL1 fixture keys");
    const pqSpki = Buffer.from(hybrid.key.pq_public_key, "base64url");

    vi.resetModules();
    vi.doMock("node:crypto", async (importOriginal) => {
      const native = await importOriginal<typeof import("node:crypto")>();
      return {
        ...native,
        createPublicKey(input: Parameters<typeof native.createPublicKey>[0]) {
          if (typeof input === "object" && "key" in input && Buffer.isBuffer(input.key) && input.key.equals(pqSpki)) {
            throw Object.assign(new Error("Unsupported public key algorithm"), { code: "ERR_OSSL_UNSUPPORTED" });
          }
          return native.createPublicKey(input);
        },
      };
    });
    try {
      const reader = await import("./license.js");
      const keys = reader.parseLicenseKeys([...classicalKeys, hybrid.key]);
      if (!keys.ok) throw new Error(`mixed issuer fixture did not parse (${keys.fault})`);
      expect(keys.keys.find((k) => k.kid === hybrid.key.kid)).toMatchObject({ pqKeyObject: null });
      expect(reader.verifyLicense(legacy.text, keys.keys, instant(legacy.now))).toEqual(legacy.expect);
      expect(reader.verifyLicense(hybrid.initial, keys.keys, at)).toEqual({ ok: false, reason: "unknown_key" });
      expect(reader.parseLicenseKeys([hybrid.key, { ...hybrid.key, alg: "Ed25519" }])).toEqual({
        ok: false,
        fault: "duplicate_kid",
        index: 1,
      });
      expect(reader.parseLicenseKeys([{ ...hybrid.key, pq_public_key: hybrid.key.public_key }])).toEqual({
        ok: false,
        fault: "bad_public_key",
        index: 0,
      });
    } finally {
      vi.doUnmock("node:crypto");
      vi.resetModules();
    }
  });
});

// The format's step 1: a clock that gives no valid time is an error, never a pass.
describe("the clock", () => {
  const valid = file.vectors.find((v) => v.name === "valid_bound");
  const expired = file.vectors.find((v) => v.name === "window_now_equals_expires_at");

  it("throws for a clock that is not a finite number, for a valid and an expired license alike", () => {
    const keys = keySet("one");
    for (const text of [valid?.text ?? "", expired?.text ?? "", "garbage"]) {
      for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
        expect(() => verifyLicense(text, keys, bad as AwsInstant)).toThrow(RangeError);
      }
    }
  });
});

describe("what a failure carries", () => {
  const keys = keySet("one");
  const signedBadField = (() => {
    const k = file.test_keys[0];
    if (!k) throw new Error("no test key");
    const body = Buffer.from(JSON.stringify({ v: 1, kid: k.kid, licensee: "x", estate: "" }), "utf8").toString(
      "base64url",
    );
    const sig = sign(null, Buffer.from(`WDL1.${body}`), testPrivateKey(k.seed_label)).toString("base64url");
    return `WDL1.${body}.${sig}`;
  })();

  it("returns no payload before the signature and the fields have both passed", () => {
    for (const v of file.vectors) {
      if (v.expect.ok) continue;
      const r = verifyLicense(v.text, keySet(v.key_set), instant(v.now));
      const trusted: readonly Wdl1Failure[] = ["key_retired", "not_yet_valid", "expired"];
      if (!r.ok && !trusted.includes(r.reason)) expect(r, v.name).not.toHaveProperty("payload");
    }
    const r = verifyLicense(signedBadField, keys, instant("2026-10-02T12:00:00Z"));
    expect(r).toEqual({ ok: false, reason: "invalid_fields" });
  });

  it("returns the validated payload with key_retired, not_yet_valid and expired", () => {
    for (const name of [
      "retired_key_issued_1s_after_not_after",
      "window_1s_before_not_before",
      "window_after_expires_at",
    ]) {
      const v = file.vectors.find((x) => x.name === name);
      if (!v) throw new Error(name);
      const r = verifyLicense(v.text, keySet(v.key_set), instant(v.now));
      expect(r.ok).toBe(false);
      expect(r.payload?.license_id, name).toBe("0f6b8a52-3c1d-4e7a-9b2f-6d4c8e1a7b30");
    }
  });

  it("freezes the payload it returns", () => {
    const v = file.vectors.find((x) => x.name === "valid_bound");
    const r = verifyLicense(v?.text ?? "", keys, instant("2026-10-02T12:00:00Z"));
    expect(r.ok).toBe(true);
    expect(Object.isFrozen(r.payload)).toBe(true);
    expect(Object.isFrozen(r.payload?.features)).toBe(true);
  });
});

describe("the scalar check against signature malleability", () => {
  const L = 2n ** 252n + 27742317777372353535851937790883648493n;
  const withScalar = (s: bigint): Uint8Array => {
    const sig = new Uint8Array(64);
    let t = s;
    for (let i = 0; i < 32; i += 1) {
      sig[32 + i] = Number(t & 255n);
      t >>= 8n;
    }
    return sig;
  };

  it("accepts S below L and refuses S equal to or above L", () => {
    expect(signatureScalarIsCanonical(withScalar(0n))).toBe(true);
    expect(signatureScalarIsCanonical(withScalar(L - 1n))).toBe(true);
    expect(signatureScalarIsCanonical(withScalar(L))).toBe(false);
    expect(signatureScalarIsCanonical(withScalar(L + 1n))).toBe(false);
    expect(signatureScalarIsCanonical(withScalar(2n ** 256n - 1n))).toBe(false);
  });

  it("refuses anything that is not 64 bytes", () => {
    expect(signatureScalarIsCanonical(new Uint8Array(63))).toBe(false);
    expect(signatureScalarIsCanonical(new Uint8Array(65))).toBe(false);
  });
});

describe("the key list", () => {
  const good = file.key_sets.rotated as readonly Record<string, unknown>[];

  it("accepts an array and the website's {keys: [...]} shape alike", () => {
    const a = parseLicenseKeys(good);
    const b = parseLicenseKeys({ keys: good });
    expect(a.ok && b.ok).toBe(true);
    if (a.ok && b.ok)
      expect(a.keys.map((k) => [k.kid, k.notAfterMs])).toEqual(b.keys.map((k) => [k.kid, k.notAfterMs]));
  });

  it("keeps the WDL1 trust list usable beside a future algorithm without counting that key", () => {
    const future = { kid: "future", alg: "ML-DSA", public_key: "unused", not_after: null };
    const classical = parseLicenseKeys(good);
    expect(parseLicenseKeys([...good, future])).toEqual(classical);
    expect(parseLicenseKeys([future])).toEqual({ ok: false, fault: "bad_alg", index: 0 });
    expect(parseLicenseKeys([future, { ...future, alg: "Ed25519" }])).toEqual({
      ok: false,
      fault: "duplicate_kid",
      index: 1,
    });
  });

  it("refuses a malformed list whole, naming the fault and the entry", () => {
    const first = good[0] ?? {};
    const cases: [unknown, string, number][] = [
      [null, "not_a_list", -1],
      [{ keys: "x" }, "not_a_list", -1],
      [[1], "not_an_object", 0],
      [[{ ...first, kid: "" }], "bad_kid", 0],
      [[{ ...first, kid: "a b" }], "bad_kid", 0],
      [[first, first], "duplicate_kid", 1],
      [[{ ...first, alg: "" }], "bad_alg", 0],
      [[{ ...first, public_key: "AAAA" }], "bad_public_key", 0],
      [[{ ...first, public_key: `${String(first.public_key)}=` }], "bad_public_key", 0],
      [[{ ...first, public_key: 1 }], "bad_public_key", 0],
      [[{ ...first, not_after: "2026-09-30T00:00:00+00:00" }], "bad_not_after", 0],
      [[{ ...first, not_after: 0 }], "bad_not_after", 0],
    ];
    for (const [input, fault, index] of cases) {
      expect(parseLicenseKeys(input), JSON.stringify(input)).toEqual({ ok: false, fault, index });
    }
  });

  it("treats a missing not_after as null, as the website does", () => {
    const { not_after: _drop, ...rest } = good[1] ?? {};
    const r = parseLicenseKeys([rest]);
    expect(r.ok && r.keys[0]?.not_after === null && r.keys[0]?.notAfterMs === null).toBe(true);
  });

  it("returns frozen keys", () => {
    const r = parseLicenseKeys(good);
    expect(r.ok && Object.isFrozen(r.keys) && r.keys.every((k) => Object.isFrozen(k))).toBe(true);
  });

  it("verifies nothing against an empty list", () => {
    const v = file.vectors.find((x) => x.name === "valid_bound");
    const r = verifyLicense(v?.text ?? "", [], instant("2026-10-02T12:00:00Z"));
    expect(r).toEqual({ ok: false, reason: "unknown_key" });
  });
});

describe("helpers shared with the website's verifier", () => {
  it("trims only space, tab, CR and LF", () => {
    expect(trimLicenseText(" \t\r\nx \t\r\n")).toBe("x");
    expect(trimLicenseText("﻿ x \n")).toBe("﻿ x");
    expect(trimLicenseText(" x ")).toBe(" x ");
  });

  it("decodes base64url exactly as Node does for canonical input, and refuses everything else", () => {
    for (let n = 0; n <= 64; n += 1) {
      const raw = Buffer.from(Array.from({ length: n }, (_, i) => (i * 37 + n) & 255));
      const text = raw.toString("base64url");
      expect(Buffer.from(decodeBase64url(text) ?? [])).toEqual(raw);
    }
    for (const bad of ["A", "AA==", "A+", "A/", "AB", "AAB", " AAAA", "AA\nAA"]) {
      expect(decodeBase64url(bad), JSON.stringify(bad)).toBeNull();
    }
  });

  it("parses RFC 3339 UTC only, with the website's fraction rule", () => {
    expect(parseUtcTimestamp("2026-10-01T00:00:00Z")).toBe(Date.UTC(2026, 9, 1));
    expect(parseUtcTimestamp("2026-10-01T00:00:00.5Z")).toBe(Date.UTC(2026, 9, 1) + 500);
    expect(parseUtcTimestamp("2026-10-01T00:00:00.123456789Z")).toBe(Date.UTC(2026, 9, 1) + 123);
    for (const bad of ["2026-10-01T00:00:00+00:00", "2026-02-30T00:00:00Z", "2026-10-01 00:00:00Z", 1, null]) {
      expect(parseUtcTimestamp(bad), String(bad)).toBeNull();
    }
  });
});

// Runs `fn` with the Date global replaced by one that moves every calendar answer by `shiftMs`, as code loaded after
// the kernel could. Date.UTC and new Date(ms) are moved together, so a parser that rolls a date and checks it back
// through Date sees nothing wrong. Restored however `fn` ends.
function underForgedDate<T>(shiftMs: number, fn: () => T): T {
  const Real = globalThis.Date;
  class Forged extends Real {
    constructor(...args: unknown[]) {
      if (args.length === 0) super();
      else super(typeof args[0] === "number" ? args[0] - shiftMs : String(args[0]));
    }
    static override UTC(...args: Parameters<DateConstructor["UTC"]>): number {
      return Real.UTC(...args) + shiftMs;
    }
  }
  globalThis.Date = Forged as unknown as DateConstructor;
  try {
    return fn();
  } finally {
    globalThis.Date = Real;
  }
}

// The issuer's parser, as the website's license module has it, kept here as the oracle the kernel's own calendar
// must agree with on every input.
function issuerParse(value: string): number | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$/.exec(value);
  if (!m) return null;
  const [y, mo, d, h, mi, s] = [1, 2, 3, 4, 5, 6].map((i) => Number(m[i])) as [
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  const ms = Date.UTC(y, mo - 1, d, h, mi, s);
  const check = new Date(ms);
  if (
    check.getUTCFullYear() !== y ||
    check.getUTCMonth() !== mo - 1 ||
    check.getUTCDate() !== d ||
    check.getUTCHours() !== h ||
    check.getUTCMinutes() !== mi ||
    check.getUTCSeconds() !== s
  ) {
    return null;
  }
  const frac = m[7] ? Number(`0.${m[7]}`) * 1000 : 0;
  return ms + Math.floor(frac);
}

describe("a signed time means what the kernel's own calendar says, whatever replaces Date", () => {
  const pad = (n: number, w: number) => String(n).padStart(w, "0");

  it("parses every timestamp exactly as the issuer does", () => {
    let compared = 0;
    for (const y of [0, 1, 99, 100, 1600, 1969, 1970, 2000, 2024, 2025, 2100, 9999])
      for (let mo = 0; mo <= 13; mo += 1)
        for (const d of [0, 1, 28, 29, 30, 31, 32])
          for (const h of [0, 23, 24])
            for (const mi of [0, 59, 60])
              for (const s of [0, 59, 60])
                for (const frac of ["", ".5", ".999999999"]) {
                  const text = `${pad(y, 4)}-${pad(mo, 2)}-${pad(d, 2)}T${pad(h, 2)}:${pad(mi, 2)}:${pad(s, 2)}${frac}Z`;
                  expect(parseUtcTimestamp(text), text).toBe(issuerParse(text));
                  compared += 1;
                }
    expect(compared).toBe(95_256);
  });

  // The reviewer's proof, as a test: valid_bound expires 2027-10-01. Judged two weeks later it is expired, and a Date
  // global that moves that one instant thirty days on does not make it valid again.
  it("keeps an expired license expired under a forged Date global (IN-A3)", () => {
    const v = file.vectors.find((x) => x.name === "valid_bound");
    if (v === undefined) throw new Error("no valid_bound vector");
    const at = instant("2027-10-15T00:00:00Z");
    expect(verifyLicense(v.text, keySet(v.key_set), at)).toMatchObject({ ok: false, reason: "expired" });
    const shift = 30 * 86_400_000;
    underForgedDate(shift, () => {
      // The forgery is real: the platform calendar now answers thirty days late.
      expect(Date.UTC(2027, 9, 1)).toBe(instant("2027-10-31T00:00:00Z"));
      expect(issuerParse("2027-10-01T00:00:00Z")).toBe(instant("2027-10-31T00:00:00Z"));
      expect(parseUtcTimestamp("2027-10-01T00:00:00Z")).toBe(instant("2027-10-01T00:00:00Z"));
      expect(verifyLicense(v.text, keySet(v.key_set), at)).toMatchObject({ ok: false, reason: "expired" });
    });
  });
});
