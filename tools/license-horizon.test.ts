import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import {
  applyHorizon,
  buildDateFrom,
  checkHorizon,
  formatKeysFile,
  HORIZON_MAX_DAYS,
  HORIZON_MIN_DAYS,
  KEYS_FILE,
  type KeysFile,
  main,
  parseBuildDate,
  parseKeysFile,
} from "./license-horizon.js";

// The release-build tool that gives every built-in license key a horizon (D41).
//
// A key with `not_after: null` forges forever on an install that never upgrades, if it ever leaks. So at release
// build every key gets a `not_after` no later than the build date plus 730 days, and at least one key reaches at least
// 365 days out, so the release can verify renewals for a year at the least. By the format's own rule nothing a key
// signs is valid after its `not_after` plus 400 days, so a stolen key's reach ends on a date fixed in the release.
//
// The tool never moves a key's `not_after` later unless the key is named with --renew. A retirement the vendor set
// (a compromise date, a rotation) therefore survives every rebuild, and a forgotten --renew fails the check loudly
// instead of quietly extending trust.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const DAY = 86_400_000;
const BUILD = Date.UTC(2026, 9, 3);

const KEY_A = { kid: "wd1-6540bc2b7d5f5437", public_key: "xp1OBLFr4fEpIYltv6fRJ6N-ucuUWBqPR8ZATJI-AHE" };
const KEY_B = { kid: "wd1-d6becec2301ceb35", public_key: "VzWA1ozGf9vxRSmcmMpfkezupRZScgLTtuya6v5OgK0" };

function entry(k: { kid: string; public_key: string }, notAfter: string | null) {
  return { kid: k.kid, alg: "Ed25519" as const, public_key: k.public_key, not_after: notAfter };
}

function file(...keys: ReturnType<typeof entry>[]): KeysFile {
  return { keys };
}

function iso(ms: number): string {
  return new Date(ms).toISOString().replace(".000Z", "Z");
}

function scratch(): string {
  return makeTempDir("wd-license-horizon-");
}

describe("the build date", () => {
  it("reads YYYY-MM-DD as midnight UTC, and nothing else", () => {
    expect(parseBuildDate("2026-10-03")).toBe(BUILD);
    for (const bad of ["2026-10-3", "2026-02-30", "2026-10-03T00:00:00Z", "", " 2026-10-03", "20261003"]) {
      expect(() => parseBuildDate(bad), bad).toThrow();
    }
  });

  it("comes from --build-date, else from SOURCE_DATE_EPOCH floored to its day, else is refused", () => {
    expect(buildDateFrom("2026-10-03", {})).toBe(BUILD);
    expect(buildDateFrom(null, { SOURCE_DATE_EPOCH: String(BUILD / 1000 + 3_600 * 23) })).toBe(BUILD);
    expect(buildDateFrom("2026-10-03", { SOURCE_DATE_EPOCH: "1" })).toBe(BUILD);
    expect(() => buildDateFrom(null, {})).toThrow(/build date/);
    expect(() => buildDateFrom(null, { SOURCE_DATE_EPOCH: "soon" })).toThrow();
    expect(() => buildDateFrom(null, { SOURCE_DATE_EPOCH: "-5" })).toThrow();
  });
});

describe("applyHorizon", () => {
  const horizon = iso(BUILD + HORIZON_MAX_DAYS * DAY);

  it("gives a key with no not_after the build date plus 730 days by default", () => {
    const out = applyHorizon(file(entry(KEY_A, null), entry(KEY_B, null)), BUILD);
    expect(out.keys.map((k) => k.not_after)).toEqual([horizon, horizon]);
    expect(horizon).toBe("2028-10-02T00:00:00Z");
  });

  it("takes a shorter horizon between 365 and 730 days, and refuses one outside", () => {
    const out = applyHorizon(file(entry(KEY_A, null)), BUILD, { days: 400 });
    expect(out.keys[0]?.not_after).toBe(iso(BUILD + 400 * DAY));
    for (const days of [HORIZON_MIN_DAYS - 1, HORIZON_MAX_DAYS + 1, 500.5, Number.NaN]) {
      expect(() => applyHorizon(file(entry(KEY_A, null)), BUILD, { days }), String(days)).toThrow();
    }
  });

  it("never moves a not_after later unless the key is named to renew", () => {
    const earlier = iso(BUILD + 100 * DAY);
    const out = applyHorizon(file(entry(KEY_A, earlier), entry(KEY_B, null)), BUILD);
    expect(out.keys[0]?.not_after).toBe(earlier);
    expect(out.keys[1]?.not_after).toBe(horizon);
  });

  it("pulls a not_after beyond the horizon back to it, renewed or not", () => {
    const far = iso(BUILD + 3_000 * DAY);
    const out = applyHorizon(file(entry(KEY_A, far)), BUILD);
    expect(out.keys[0]?.not_after).toBe(horizon);
  });

  it("renews a named key that is still in service up to the horizon", () => {
    const old = iso(BUILD + 200 * DAY);
    const out = applyHorizon(file(entry(KEY_A, old), entry(KEY_B, old)), BUILD, { renew: [KEY_A.kid] });
    expect(out.keys.map((k) => k.not_after)).toEqual([horizon, old]);
  });

  it("preserves both public keys and their identifiers when renewing a hybrid issuer", () => {
    const path = new URL("../src/authority/kernel/data/license-keys.json", import.meta.url);
    const { keys } = parseKeysFile(readFileSync(path, "utf8"));
    const key = keys.find((k) => k.alg !== "Ed25519");
    if (!key) throw new Error("missing hybrid issuer");
    const newBuild = BUILD + 10 * DAY;
    const result = applyHorizon({ keys: [key] }, newBuild, { renew: [key.kid] });
    expect(result.keys).toEqual([{ ...key, not_after: iso(newBuild + 730 * DAY) }]);
    expect(checkHorizon(formatKeysFile(result), newBuild)).toEqual([]);
  });

  it("refuses to renew a key whose not_after has passed: that would bring a retired key back", () => {
    const past = iso(BUILD - DAY);
    expect(() => applyHorizon(file(entry(KEY_A, past)), BUILD, { renew: [KEY_A.kid] })).toThrow(/retired/);
    const atBuild = iso(BUILD);
    expect(() => applyHorizon(file(entry(KEY_A, atBuild)), BUILD, { renew: [KEY_A.kid] })).toThrow(/retired/);
  });

  it("refuses to renew a kid the file does not hold", () => {
    expect(() => applyHorizon(file(entry(KEY_A, null)), BUILD, { renew: ["wd1-0000000000000000"] })).toThrow(
      /not in the key file/,
    );
  });

  it("keeps a retirement already past exactly as it was", () => {
    const past = iso(BUILD - 30 * DAY);
    const out = applyHorizon(file(entry(KEY_A, past), entry(KEY_B, null)), BUILD);
    expect(out.keys[0]?.not_after).toBe(past);
  });

  it("does not change its input", () => {
    const input = file(entry(KEY_A, null));
    applyHorizon(input, BUILD);
    expect(input.keys[0]?.not_after).toBeNull();
  });
});

describe("checkHorizon", () => {
  const good = file(entry(KEY_A, iso(BUILD + 730 * DAY)), entry(KEY_B, iso(BUILD + 400 * DAY)));
  const problems = (f: KeysFile, at = BUILD): string[] => checkHorizon(formatKeysFile(f), at);

  it("passes a file that keeps the rule", () => {
    expect(problems(good)).toEqual([]);
  });

  it("refuses a key with no not_after", () => {
    expect(problems(file(entry(KEY_A, iso(BUILD + 730 * DAY)), entry(KEY_B, null))).join()).toMatch(/no not_after/);
  });

  it("refuses a not_after more than 730 days after the build date", () => {
    expect(problems(file(entry(KEY_A, iso(BUILD + 730 * DAY + 1000)))).join()).toMatch(/730/);
  });

  it("refuses a file in which no key reaches 365 days", () => {
    expect(problems(file(entry(KEY_A, iso(BUILD + 365 * DAY - 1000)))).join()).toMatch(/365/);
    expect(problems(file(entry(KEY_A, iso(BUILD + 365 * DAY))))).toEqual([]);
  });

  it("goes stale as the build date moves on, so a release cannot ship last year's horizon", () => {
    expect(problems(good, BUILD + 366 * DAY).join()).toMatch(/365/);
  });

  it("refuses a kid that is not derived from its public key", () => {
    expect(problems(file({ ...entry(KEY_A, iso(BUILD + 730 * DAY)), kid: KEY_B.kid })).join()).toMatch(/kid/);
  });

  it("refuses an empty list, a duplicate kid, and a list that does not parse", () => {
    expect(problems(file()).join()).toMatch(/no keys/);
    const a = entry(KEY_A, iso(BUILD + 730 * DAY));
    expect(problems(file(a, a)).join()).toMatch(/duplicate_kid/);
    expect(problems(file({ ...a, alg: "ES256" as "Ed25519" })).join()).toMatch(/bad_alg/);
    expect(checkHorizon("{", BUILD).join()).toMatch(/strict JSON/);
    expect(checkHorizon('{"keys":[],"keys":[]}', BUILD).join()).toMatch(/strict JSON/);
  });

  it("refuses any shape but the website's: {keys}, and each key exactly kid, alg, public_key, not_after", () => {
    const a = entry(KEY_A, iso(BUILD + 730 * DAY));
    expect(checkHorizon(JSON.stringify([a]), BUILD).join()).toMatch(/shape/);
    expect(checkHorizon(`${JSON.stringify({ keys: [a], extra: 1 }, null, 2)}\n`, BUILD).join()).toMatch(/shape/);
    const extra = { ...a, comment: "x" };
    expect(checkHorizon(`${JSON.stringify({ keys: [extra] }, null, 2)}\n`, BUILD).join()).toMatch(/fields/);
    const reordered = { alg: a.alg, kid: a.kid, public_key: a.public_key, not_after: a.not_after };
    expect(checkHorizon(`${JSON.stringify({ keys: [reordered] }, null, 2)}\n`, BUILD).join()).toMatch(/fields/);
  });

  it("refuses bytes the tool would not have written", () => {
    expect(checkHorizon(JSON.stringify(good), BUILD).join()).toMatch(/bytes/);
    expect(checkHorizon(formatKeysFile(good).trimEnd(), BUILD).join()).toMatch(/bytes/);
  });

  it("says nothing it read from the file other than kids it has already checked", () => {
    const hostile = `${JSON.stringify({ keys: [{ kid: "<script>", alg: "x", public_key: "y", not_after: 1 }] })}`;
    expect(checkHorizon(hostile, BUILD).join()).not.toContain("<script>");
  });
});

describe("the file format", () => {
  it("is two-space JSON with a final newline, and parses back to the same file", () => {
    const f = file(entry(KEY_A, "2028-10-02T00:00:00Z"));
    const text = formatKeysFile(f);
    expect(text).toBe(`${JSON.stringify(f, null, 2)}\n`);
    expect(parseKeysFile(text)).toEqual(f);
  });
});

describe("the command", () => {
  function run(argv: string[], env: Record<string, string> = {}): Promise<{ code: number; out: string }> {
    let out = "";
    return main(
      argv,
      (s) => {
        out += s;
      },
      env,
    ).then((code) => ({ code, out }));
  }

  it("checks the committed key file against the build date it was made for", async () => {
    const r = await run(["--build-date", "2026-10-03"]);
    expect(r.code).toBe(0);
    expect(r.out).toContain(KEYS_FILE);
  });

  it("fails the committed file a year later, until a release renews it", async () => {
    const r = await run(["--build-date", "2027-10-04"]);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/365/);
  });

  it("writes a horizon, prints the new SHA-256, and is idempotent", async () => {
    const dir = scratch();
    const path = join(dir, "license-keys.json");
    writeFileSync(path, formatKeysFile(file(entry(KEY_A, null), entry(KEY_B, null))));
    const first = await run(["--file", path, "--build-date", "2026-10-03", "--write"]);
    expect(first.code).toBe(0);
    const bytes = readFileSync(path);
    expect(first.out).toContain(createHash("sha256").update(bytes).digest("hex"));
    const second = await run(["--file", path, "--build-date", "2026-10-03", "--write"]);
    expect(second.code).toBe(0);
    expect(readFileSync(path)).toEqual(bytes);
    expect(parseKeysFile(bytes.toString("utf8")).keys.map((k) => k.not_after)).toEqual([
      "2028-10-02T00:00:00Z",
      "2028-10-02T00:00:00Z",
    ]);
  });

  it("reproduces the committed WDL1 entries from the website's published list at the fixture date", async () => {
    const dir = scratch();
    const path = join(dir, "license-keys.json");
    writeFileSync(path, formatKeysFile(file(entry(KEY_A, null), entry(KEY_B, null))));
    expect((await run(["--file", path, "--build-date", "2026-10-03", "--write"])).code).toBe(0);
    const shipped = parseKeysFile(readFileSync(join(ROOT, KEYS_FILE), "utf8"));
    const legacy = formatKeysFile({ keys: shipped.keys.filter((k) => k.alg === "Ed25519") });
    expect(readFileSync(path)).toEqual(Buffer.from(legacy));
  });

  it("renews only the keys named, and uses SOURCE_DATE_EPOCH when no date is given", async () => {
    const dir = scratch();
    const path = join(dir, "license-keys.json");
    const old = "2027-06-01T00:00:00Z";
    writeFileSync(path, formatKeysFile(file(entry(KEY_A, old), entry(KEY_B, old))));
    const epoch = String(Date.UTC(2026, 11, 1) / 1000);
    const r = await run(["--file", path, "--write", "--renew", KEY_B.kid], { SOURCE_DATE_EPOCH: epoch });
    expect(r.code).toBe(0);
    const keys = parseKeysFile(readFileSync(path, "utf8")).keys;
    expect(keys.map((k) => k.not_after)).toEqual([old, iso(Date.UTC(2026, 11, 1) + 730 * DAY)]);
  });

  it("writes nothing when the result would break the rule", async () => {
    const dir = scratch();
    const path = join(dir, "license-keys.json");
    const soon = "2026-12-01T00:00:00Z";
    const before = formatKeysFile(file(entry(KEY_A, soon)));
    writeFileSync(path, before);
    const r = await run(["--file", path, "--build-date", "2026-10-03", "--write"]);
    expect(r.code).toBe(1);
    expect(readFileSync(path, "utf8")).toBe(before);
  });

  it("refuses unknown arguments and a missing value", async () => {
    await expect(run(["--bogus"])).rejects.toThrow(/unknown argument/);
    await expect(run(["--build-date"])).rejects.toThrow(/needs a value/);
    await expect(run(["--renew"])).rejects.toThrow(/needs a value/);
  });
});
