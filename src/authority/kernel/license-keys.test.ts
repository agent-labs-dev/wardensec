import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  buildDateFrom,
  checkHorizon,
  formatKeysFile,
  HORIZON_MAX_DAYS,
  HORIZON_MIN_DAYS,
} from "../../../tools/license-horizon.js";
import { property } from "../../testing/rng.js";
import type { AwsInstant } from "./clock.js";
import {
  HYBRID_LICENSE_ALG,
  type LicenseKey,
  type LicenseKeyEntry,
  parseLicenseKeys,
  verifyLicense,
} from "./license.js";
import { builtInLicenseKeys, licenseKeysHorizon } from "./licstate.js";
import { parseStrict } from "./strictjson.js";

// The tests state their instants; a reader takes them from S3 LastModified or a Now (clock.ts).
const aws = (ms: number): AwsInstant => ms as AwsInstant;

// The built-in license keys.
//
// The product compiles in the WDL1 signing key and standby, and the WDL2 KMS issuer pair. It never fetches a key or
// takes an override. Every issuer carries a horizon: a `not_after` no
// later than the build date plus 730 days, with at least one key 365 days out or more. The format bounds what a key
// can sign to its `not_after` plus 400 days, so a stolen key forges only up to a date fixed in this release.
//
// The legacy entries retain the bytes pinned by the website's WDL1 issuer.

const LICENSE_KEYS_SHA256 = "c414544968c5c31dfc71241a31cd35a75c792d625c219f2049c9f9c080a0fff5";
const WDL1_KEYS_SHA256 = "0e1ed82b84659e9ee02c757170b7128b0e1b752d79fda26e86c6bf6753dd70d3";
const KMS_ED_SPKI_SHA256 = "1ba581982fdae28c2626b7490fe518cb93954feac1762ca4d2297d31b8e67827";
const KMS_PQ_SPKI_SHA256 = "d5734b7d970da49dfa7a4f792cdd738052f964c7d26b485f2bdc1cf5e6795f7b";

// The build date the committed file was made for. tools/license-horizon.ts --build-date 2026-10-03 --write.
const BUILD_DATE = Date.UTC(2026, 9, 3);
const DAY = 86_400_000;

// The vendor's public keys as published, written out again by hand.
const PRODUCTION_KEYS: readonly { kid: string; public_key: string }[] = [
  { kid: "wd1-6540bc2b7d5f5437", public_key: "xp1OBLFr4fEpIYltv6fRJ6N-ucuUWBqPR8ZATJI-AHE" },
  { kid: "wd1-d6becec2301ceb35", public_key: "VzWA1ozGf9vxRSmcmMpfkezupRZScgLTtuya6v5OgK0" },
];

const FILE = new URL("./data/license-keys.json", import.meta.url);
const bytes = readFileSync(FILE);
const text = bytes.toString("utf8");

const parsed = parseStrict(text);
if (!parsed.ok) throw new Error(`license-keys.json is not strict JSON: ${parsed.fault}`);
const file = parsed.value as unknown as { keys: LicenseKeyEntry[] };
const legacy = file.keys.filter((k) => k.alg === "Ed25519");

describe("the key file", () => {
  it("is the pinned file, byte for byte", () => {
    expect(createHash("sha256").update(bytes).digest("hex")).toBe(LICENSE_KEYS_SHA256);
  });

  it("has the legacy entry shape and adds both PQ fields for the hybrid issuer", () => {
    expect(Object.keys(file)).toEqual(["keys"]);
    const fields = ["kid", "alg", "public_key", "not_after"];
    for (const k of file.keys) {
      expect(Object.keys(k)).toEqual(k.alg === HYBRID_LICENSE_ALG ? [...fields, "pq_kid", "pq_public_key"] : fields);
    }
  });

  it("is in the tool's own form, so a rebuild at the same date changes no byte", () => {
    expect(formatKeysFile(file as Parameters<typeof formatKeysFile>[0])).toBe(text);
  });

  it("keeps the vendor's legacy signing key and standby byte-for-byte", () => {
    expect(legacy.map((k) => ({ kid: k.kid, public_key: k.public_key }))).toEqual(PRODUCTION_KEYS);
    expect(
      createHash("sha256")
        .update(formatKeysFile({ keys: legacy }))
        .digest("hex"),
    ).toBe(WDL1_KEYS_SHA256);
  });

  it("derives each WDL1 kid from its raw 32-byte Ed25519 key", () => {
    for (const k of legacy) {
      const raw = Buffer.from(k.public_key, "base64url");
      expect(raw.length, k.kid).toBe(32);
      expect(raw.toString("base64url"), k.kid).toBe(k.public_key);
      expect(k.kid).toBe(`wd1-${createHash("sha256").update(raw).digest("hex").slice(0, 16)}`);
    }
  });

  it("pins exactly the production KMS SPKI pair with WDL2-only issuer IDs", () => {
    expect(file.keys).toHaveLength(3);
    const key = file.keys.find((k) => k.alg === HYBRID_LICENSE_ALG);
    if (key?.alg !== HYBRID_LICENSE_ALG) throw new Error("missing production hybrid issuer");
    const ed = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: key.public_key }, format: "jwk" }).export({
      format: "der",
      type: "spki",
    });
    const pq = Buffer.from(key.pq_public_key, "base64url");
    expect(createHash("sha256").update(ed).digest("hex")).toBe(KMS_ED_SPKI_SHA256);
    expect(createHash("sha256").update(pq).digest("hex")).toBe(KMS_PQ_SPKI_SHA256);
    expect(key.kid).toBe(`wdl-${KMS_ED_SPKI_SHA256.slice(0, 16)}`);
    expect(key.pq_kid).toBe(`wdp-${KMS_PQ_SPKI_SHA256.slice(0, 16)}`);
  });

  it("holds no test key", () => {
    for (const k of file.keys) expect(k.kid).not.toMatch(/^wd-test-/);
  });
});

describe("the horizon", () => {
  const notAfters = file.keys.map((k) => (k.not_after === null ? null : Date.parse(k.not_after)));

  it("gives every key a not_after, in whole-second RFC 3339 UTC", () => {
    for (const k of file.keys) {
      expect(k.not_after, k.kid).not.toBeNull();
      expect(k.not_after, k.kid).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    }
  });

  it("puts every not_after within 730 days of the build date", () => {
    for (const n of notAfters) expect(n).not.toBeNull();
    for (const n of notAfters) expect(n as number).toBeLessThanOrEqual(BUILD_DATE + HORIZON_MAX_DAYS * DAY);
  });

  it("puts at least one key 365 days or more past the build date", () => {
    expect(Math.max(...notAfters.map((n) => n ?? 0))).toBeGreaterThanOrEqual(BUILD_DATE + HORIZON_MIN_DAYS * DAY);
  });

  it("passes the release tool's own check at the build date", () => {
    expect(checkHorizon(text, BUILD_DATE)).toEqual([]);
  });

  // The constant above is the date the committed file was made for, so on its own this block passes for ever. A build
  // that states its own date (SOURCE_DATE_EPOCH, which the image build passes to the test stage) is held to that date
  // too: a tree built more than 365 days after the keys were last given a horizon cannot verify a year of renewals,
  // and fails here until somebody runs tools/license-horizon.ts --write for it.
  it("passes the release tool's own check at the date this build states, or the committed one", () => {
    const stated = process.env.SOURCE_DATE_EPOCH;
    const built = stated === undefined || stated === "" ? BUILD_DATE : buildDateFrom(null, process.env);
    expect(checkHorizon(text, built), `build date ${new Date(built).toISOString().slice(0, 10)}`).toEqual([]);
  });

  it("fails the release tool's check for a build stated a year past the committed horizon", () => {
    const latest = Math.max(...notAfters.map((n) => n ?? 0));
    const late = buildDateFrom(null, { SOURCE_DATE_EPOCH: String(Math.floor(latest / 1000)) });
    expect(checkHorizon(text, late)).not.toEqual([]);
  });

  it("is what the console reports as the date until which this release can verify licenses", () => {
    const r = builtInLicenseKeys();
    expect(r.ok).toBe(true);
    if (r.ok) expect(licenseKeysHorizon(r.keys)).toBe(Math.max(...notAfters.map((n) => n ?? 0)));
  });
});

describe("the compiled-in list", () => {
  it("parses whole, with the file's keys in the file's order", () => {
    const r = builtInLicenseKeys();
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.keys.map((k) => [k.kid, k.public_key, k.not_after])).toEqual(
      file.keys.map((k) => [k.kid, k.public_key, k.not_after]),
    );
  });

  it("is the same answer each call, frozen, so no caller can add a key", () => {
    const a = builtInLicenseKeys();
    const b = builtInLicenseKeys();
    expect(a).toBe(b);
    expect(Object.isFrozen(a)).toBe(true);
    if (a.ok) {
      expect(Object.isFrozen(a.keys)).toBe(true);
      expect(() => (a.keys as LicenseKey[]).push(a.keys[0] as LicenseKey)).toThrow();
    }
  });

  it("matches a parse of the file read from disk", () => {
    const r = parseLicenseKeys(file);
    const b = builtInLicenseKeys();
    expect(r.ok && b.ok).toBe(true);
    if (r.ok && b.ok) expect(b.keys.map((k) => k.notAfterMs)).toEqual(r.keys.map((k) => k.notAfterMs));
  });
});

// What the horizon buys: with the committed not_after, nothing a key signs verifies after not_after plus 400 days,
// whatever issued_at and expires_at the signer writes. The production private keys are not here, so the bound is
// shown with a test key given the same not_after as the production signing key.
describe("a stolen key's reach ends on a fixed date", () => {
  const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
  const seed = createHash("sha256").update("wardensec wdl1 test vector key 1", "utf8").digest();
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  const notAfter = file.keys[0]?.not_after ?? null;
  const parsedKeys = parseLicenseKeys([
    {
      kid: "wd-test-0000000000000001",
      alg: "Ed25519",
      public_key: "lZ6QB4BG_WKY14MnVLJ6qpSVPOA3aisStyx6DxEtU74",
      not_after: notAfter,
    },
  ]);
  if (!parsedKeys.ok) throw new Error("test key list does not parse");
  const keys = parsedKeys.keys;
  const reachEnd = Date.parse(notAfter ?? "") + 400 * DAY;
  const iso = (ms: number): string => new Date(ms).toISOString();

  function forge(issuedMs: number, notBeforeMs: number, expiresMs: number): string {
    const payload = {
      v: 1,
      kid: "wd-test-0000000000000001",
      license_id: "7e0c5a3b-1d2f-4c6e-8a9b-0f1e2d3c4b5a",
      account_id: "acct",
      licensee: "Forged",
      estate: "any",
      hub_account_id: null,
      plan: "pro",
      features: ["defend"],
      issued_at: iso(issuedMs),
      not_before: iso(notBeforeMs),
      expires_at: iso(expiresMs),
    };
    const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
    const sig = sign(null, Buffer.from(`WDL1.${body}`), privateKey).toString("base64url");
    return `WDL1.${body}.${sig}`;
  }

  it("verifies the latest license the key can sign until one millisecond before the end, and not at it", () => {
    const issued = Date.parse(notAfter ?? "");
    const license = forge(issued, issued, issued + 400 * DAY);
    expect(verifyLicense(license, keys, aws(reachEnd - 1)).ok).toBe(true);
    expect(verifyLicense(license, keys, aws(reachEnd))).toMatchObject({ ok: false, reason: "expired" });
  });

  it("verifies nothing after the end, for any times the signer writes", () => {
    property({ seed: 2020, runs: 400 }, (rand) => {
      const issued = reachEnd - rand.int(-2_000, 3_000) * DAY;
      const notBefore = issued + rand.int(-30, 30) * DAY;
      const expires = issued + rand.int(1, 500) * DAY;
      const at = reachEnd + rand.int(0, 10_000) * DAY;
      expect(verifyLicense(forge(issued, notBefore, expires), keys, aws(at)).ok).toBe(false);
    });
  });
});
