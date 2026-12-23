import { createHmac } from "node:crypto";
import { Writable } from "node:stream";
import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import { createLogger, redactDeep } from "../log.js";
import { HOSTILE_CORPUS, type HostileEntry } from "../quarantine/hostile-corpus.js";
import { sanitiseFields } from "./fields.js";
import { obsLine } from "./line.js";
import { obsLog } from "./log.js";
import {
  admitUntrusted,
  isUntrusted,
  setUntrustedKey,
  UNTRUSTED_CLASSES,
  UNTRUSTED_DOMAIN,
  UNTRUSTED_OVERSIZE,
  type Untrusted,
  untrusted,
  untrustedClass,
  untrustedDigest,
  untrustedOut,
} from "./untrusted.js";

// The hostile strings an intruder can put in a name, a key, a host or an error code: the shared hostile corpus
// (src/quarantine/hostile-corpus.ts). `marks` are substrings that must never appear in any output, chosen so that none
// of them can occur in a line by chance.
const HOSTILE: readonly HostileEntry[] = HOSTILE_CORPUS;

const KEY = new Uint8Array(32).map((_, i) => i + 1);

function capture() {
  const lines: string[] = [];
  const destination = new Writable({
    write(chunk, _encoding, callback) {
      lines.push(String(chunk));
      callback();
    },
  });
  const logger = createLogger({ level: "debug", destination });
  return { logger, lines };
}

function expectClean(output: string, entry: { raw: string; marks: readonly string[] }): void {
  expect(output.includes(entry.raw), JSON.stringify(entry.raw.slice(0, 40))).toBe(false);
  for (const mark of entry.marks) expect(output.includes(mark), `${JSON.stringify(mark)} in output`).toBe(false);
}

describe("untrusted()", () => {
  it("writes {h, len, class} and nothing else, under the fingerprint key", () => {
    setUntrustedKey(KEY);
    const u = untrusted("prod-payroll-exports-7731");
    const expected = createHmac("sha256", KEY)
      .update(`obs.v1\0prod-payroll-exports-7731`, "utf8")
      .digest("hex")
      .slice(0, 16);
    expect(UNTRUSTED_DOMAIN).toBe("obs.v1\0");
    expect(JSON.parse(JSON.stringify({ host: u }))).toEqual({ host: { h: expected, len: 25, class: "ascii" } });
    expect(untrustedOut(u)).toEqual({ h: expected, len: 25, class: "ascii" });
    expect(untrustedDigest(KEY, "prod-payroll-exports-7731")).toBe(expected);
  });

  it("is stable for one string and one key, and differs across strings and keys", () => {
    setUntrustedKey(KEY);
    const a = untrustedOut(untrusted("bucket-a"))?.h;
    expect(untrustedOut(untrusted("bucket-a"))?.h).toBe(a);
    expect(untrustedOut(untrusted("bucket-b"))?.h).not.toBe(a);
    setUntrustedKey(new Uint8Array(32).fill(9));
    expect(untrustedOut(untrusted("bucket-a"))?.h).not.toBe(a);
    expect(untrustedOut(untrusted("bucket-a"))?.h).toMatch(/^[0-9a-f]{16}$/);
    setUntrustedKey(KEY);
  });

  it("refuses a key shorter than 32 bytes and keeps a copy of the key it takes", () => {
    expect(() => setUntrustedKey(new Uint8Array(31))).toThrow(RangeError);
    const key = new Uint8Array(32).fill(7);
    setUntrustedKey(key);
    const before = untrustedOut(untrusted("x"))?.h;
    key.fill(0);
    expect(untrustedOut(untrusted("x"))?.h).toBe(before);
    setUntrustedKey(KEY);
  });

  it("counts code points and classes each string by its most telling trait", () => {
    const cases: [string, number, string][] = [
      ["plain-name", 10, "ascii"],
      ["caf\u00E9", 4, "unicode"],
      ["\u{1F525}fire", 5, "unicode"],
      ["tab\there", 8, "control"],
      ["nul\u0000", 4, "control"],
      ["zero\u200Bwidth", 10, "control"],
      ["tag\u{E0041}", 4, "control"],
      ["line\u2028sep", 8, "control"],
      ["lone\uD800", 5, "control"],
      ["\u202Eevil", 5, "bidi"],
      ["\u2067isolate\u2069", 9, "bidi"],
      ["mark\u200F", 5, "bidi"],
      ["ctl\u0007and\u202Ebidi", 12, "bidi"],
      ["a".repeat(UNTRUSTED_OVERSIZE), UNTRUSTED_OVERSIZE, "ascii"],
      ["a".repeat(UNTRUSTED_OVERSIZE + 1), UNTRUSTED_OVERSIZE + 1, "oversize"],
      [`${"\u00E9".repeat(UNTRUSTED_OVERSIZE + 1)}`, UNTRUSTED_OVERSIZE + 1, "oversize"],
      [`${"a".repeat(UNTRUSTED_OVERSIZE + 1)}\n`, UNTRUSTED_OVERSIZE + 2, "control"],
      [`${"a".repeat(UNTRUSTED_OVERSIZE + 1)}\u202E`, UNTRUSTED_OVERSIZE + 2, "bidi"],
      ["", 0, "ascii"],
    ];
    for (const [s, len, cls] of cases) {
      const out = untrustedOut(untrusted(s));
      expect(out?.len, JSON.stringify(s.slice(0, 20))).toBe(len);
      expect(out?.class, JSON.stringify(s.slice(0, 20))).toBe(cls);
      expect(untrustedClass(s)).toBe(cls);
    }
    expect(UNTRUSTED_CLASSES).toEqual(["ascii", "unicode", "control", "bidi", "oversize"]);
  });

  it("holds no text: coercion, inspection and own keys show nothing", () => {
    const u = untrusted("prod-payroll-exports-7731");
    expect(String(u)).toBe("[untrusted]");
    expect(`${u}`).toBe("[untrusted]");
    expect(Object.keys(u)).toEqual([]);
    expect(Reflect.ownKeys(u)).toEqual([]);
    expect(Object.isFrozen(u)).toBe(true);
    expect(inspect(u, { showHidden: true, depth: 5 })).not.toContain("payroll");
  });

  it("is recognized only when untrusted() made it; a look-alike is refused", () => {
    const real = untrusted("a");
    const fake = { h: "prod-payroll-exports", len: 1, class: "ascii" };
    expect(isUntrusted(real)).toBe(true);
    expect(isUntrusted(fake)).toBe(false);
    expect(untrustedOut(fake)).toBeUndefined();
    expect(admitUntrusted(fake)).toBeUndefined();
    expect(isUntrusted(Object.create(Object.getPrototypeOf(real) as object))).toBe(false);
    expect(JSON.stringify(Object.create(Object.getPrototypeOf(real) as object))).toBe("null");
    // A cast string is described as the empty string, never written.
    expect(untrustedOut(untrusted(42 as unknown as string))?.len).toBe(0);
  });
});

describe("no hostile byte reaches an output", () => {
  it("through obsLog and the product logger", () => {
    for (const entry of HOSTILE) {
      const { logger, lines } = capture();
      const log = obsLog(logger);
      log.warn("egress.refused", { host: untrusted(entry.raw), nested: { tokens: [untrusted(entry.raw)] } });
      log.child({ host: untrusted(entry.raw) }).info("run.summary", { n: 1 });
      expect(lines).toHaveLength(2);
      const output = lines.join("");
      expectClean(output, entry);
      const record = JSON.parse(lines[0] ?? "{}") as { host: Record<string, unknown> };
      expect(Object.keys(record.host).sort()).toEqual(["class", "h", "len"]);
      expect(record.host.h).toMatch(/^[0-9a-f]{16}$/);
    }
  });

  it("through JSON serialization, the form spans and exported records take", () => {
    for (const entry of HOSTILE) {
      const u = untrusted(entry.raw);
      expectClean(JSON.stringify({ attributes: { host: u }, list: [u] }), entry);
      expectClean(String(u) + inspect({ u }, { showHidden: true }), entry);
    }
  });

  it("through the raw pino path and redactDeep, the second fence", () => {
    for (const entry of HOSTILE) {
      const { logger, lines } = capture();
      logger.info({ host: untrusted(entry.raw) }, "egress.refused");
      expectClean(lines.join(""), entry);
      expect(JSON.stringify(redactDeep({ host: untrusted(entry.raw) }))).toMatch(
        /^\{"host":\{"h":"[0-9a-f]{16}","len":[0-9]+,"class":"[a-z]+"\}\}$/,
      );
    }
  });

  it("the bundles' fence refuses an Untrusted value: they hold no key", () => {
    const out: string[] = [];
    const line = obsLine({ component: "notary", write: (s) => out.push(s) });
    line.info("authority.fold", { host: untrusted("prod-payroll-exports-7731") } as unknown as Record<string, never>);
    expect(JSON.parse(out[0] ?? "{}")).toMatchObject({ host: { refused: "object" } });
    expect(sanitiseFields({ host: untrusted("x") })).toEqual({ host: { refused: "object" } });
  });
});

// Type tests, checked by tsc -p tsconfig.test.json.
declare const TAINT: unique symbol;
type TaintShape = string & { readonly [TAINT]: true };

describe("Untrusted at the type level", () => {
  it("admits Untrusted in a pod field and refuses it in a bundle field", () => {
    const { logger } = capture();
    const log = obsLog(logger);
    const host: Untrusted = untrusted("x");
    log.warn("egress.refused", { host, hosts: [host], nested: { host } });
    const line = obsLine({ component: "gate", write: () => undefined });
    // @ts-expect-error the bundles hold no fingerprint key, so they log no Untrusted
    line.info("authority.fold", { host });
    expect(true).toBe(true);
  });

  it("refuses a look-alike, and a branded estate string bare", () => {
    const { logger } = capture();
    const log = obsLog(logger);
    // The quarantine brand's shape: a string with a unique-symbol brand, and with a named one.
    const tainted = "prod-payroll-exports" as TaintShape;
    const named = "prod-payroll-exports" as string & { readonly __taint_shape: true };
    const h: string = "0123456789abcdef";
    // @ts-expect-error an object shaped like the written form, with a computed hash, is not an Untrusted
    log.warn("egress.refused", { host: { h, len: 1, class: "ascii" as const } });
    // @ts-expect-error a branded estate string is still a string: log it as untrusted(t)
    log.warn("egress.refused", { host: tainted });
    // @ts-expect-error nested in a record, too
    log.warn("egress.refused", { nested: { host: named } });
    // @ts-expect-error in a union with a closed member, too
    log.warn("egress.refused", { host: tainted as TaintShape | "none" });
    log.warn("egress.refused", { host: untrusted(tainted) });
    expect(true).toBe(true);
  });
});
