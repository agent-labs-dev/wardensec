import { createHash, createPrivateKey, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import { property, type Rand } from "../../testing/rng.js";
import type { AwsInstant, Now } from "./clock.js";
import { type LicenseKeyListResult, parseLicenseKeys } from "./license.js";
import {
  checkLicenseInstall,
  EXPIRING_DAYS,
  entitlementsOf,
  type InstalledLicense,
  LICENSE_STATE_RANK,
  type LicenseBinding,
  type LicenseNeed,
  type LicenseState,
  type LicenseStatus,
  licenseAdmits,
  licenseStatus,
  licenseStatusAtRecord,
  licensesForFold,
  usableLicenseKeys,
} from "./licstate.js";

// The tests state their instants; a reader takes them from S3 LastModified or a Now (clock.ts).
const aws = (ms: number): AwsInstant => ms as AwsInstant;

// License state, selection and safe time.
//
// The state is computed by the kernel from the licenses installed in the ledger, the effective key list, the genesis
// hub account and `Now {early, late}`:
//   - every license is judged at `now.early`, so a clock forged forward can neither expire one nor end its grace;
//   - a feature is on when any license carrying it is valid or expiring; the status
//     shown is the best license among those carrying the most features (by state, latest `expires_at`, then the
//     higher position); adding a license never removes a feature (licstate.test.ts holds the per-feature cases);
//   - a bound license must name the genesis hub account and, when the run knows it, the STS account;
//   - a degraded fold keeps the last known good license, with readable installs on top;
//   - whatever the state, the watch is on. A license only ever switches write features off.

const S = 1000;
const DAY = 86_400_000;
const T0 = Date.UTC(2026, 9, 3, 12, 0, 0);
const HUB = "123456789012";
const OTHER_HUB = "210987654321";

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
function testPrivateKey(n: 1 | 2) {
  const seed = createHash("sha256").update(`wardensec wdl1 test vector key ${n}`, "utf8").digest();
  return createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]), format: "der", type: "pkcs8" });
}
const KID = { 1: "wd-test-0000000000000001", 2: "wd-test-0000000000000002" } as const;
const PUB = {
  1: "lZ6QB4BG_WKY14MnVLJ6qpSVPOA3aisStyx6DxEtU74",
  2: "oWjm1H8MYHUnW1C57osIOpo8LaPSFR8hlVIozPChkEM",
} as const;
const PRIV = { 1: testPrivateKey(1), 2: testPrivateKey(2) } as const;

const KEY_NOT_AFTER = "2028-10-02T00:00:00Z";
function keyList(notAfter: Record<1 | 2, string | null> = { 1: KEY_NOT_AFTER, 2: KEY_NOT_AFTER }) {
  return [1, 2].map((n) => ({
    kid: KID[n as 1 | 2],
    alg: "Ed25519",
    public_key: PUB[n as 1 | 2],
    not_after: notAfter[n as 1 | 2],
  }));
}
const KEYS: LicenseKeyListResult = parseLicenseKeys(keyList());
const ONLY_KEY_2: LicenseKeyListResult = parseLicenseKeys(keyList().slice(1));
const BINDING: LicenseBinding = { genesis_hub_account_id: HUB, sts_account_id: HUB };

const iso = (ms: number): string => new Date(ms).toISOString().replace(".000Z", "Z");
const now = (early: number, late: number = early): Now => ({ early, late });

interface Spec {
  key?: 1 | 2;
  issued?: number;
  notBefore?: number;
  expires?: number;
  hub?: string | null;
  features?: string[];
  licensee?: string;
  id?: string;
}

function mint(spec: Spec = {}): string {
  const key = spec.key ?? 1;
  const issued = spec.issued ?? T0 - 10 * DAY;
  const payload = {
    v: 1,
    kid: KID[key],
    license_id: spec.id ?? "0f6b8a52-3c1d-4e7a-9b2f-6d4c8e1a7b30",
    account_id: "a3e9c2d4-7b16-4f08-8c5a-2e9d1b6f4a73",
    licensee: spec.licensee ?? "Example Ltd",
    estate: "production",
    hub_account_id: spec.hub === undefined ? HUB : spec.hub,
    plan: "pro",
    features: spec.features ?? ["watch", "defend"],
    issued_at: iso(issued),
    not_before: iso(spec.notBefore ?? issued),
    expires_at: iso(spec.expires ?? issued + 365 * DAY),
  };
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = sign(null, Buffer.from(`WDL1.${body}`), PRIV[key]).toString("base64url");
  return `WDL1.${body}.${sig}`;
}

const at = (text: string, position: number): InstalledLicense => ({ text, position });

// Each case signs and verifies Ed25519 licences; on a loaded machine the default 5 s is not enough for thousands.
const PROPERTY_TIMEOUT_MS = 60_000;

function stateOf(installed: readonly InstalledLicense[], n: Now = now(T0), keys = KEYS, binding = BINDING) {
  return licenseStatus(installed, keys, binding, n).status;
}

describe("the states", () => {
  it("is unlicensed with no license in the ledger", () => {
    expect(stateOf([])).toEqual({ state: "unlicensed" });
  });

  it("is valid with more than 30 days left at now.early, and carries the license without licensee or estate", () => {
    const s = stateOf([at(mint({ expires: T0 + 31 * DAY }), 4)]);
    expect(s.state).toBe("valid");
    expect(s.position).toBe(4);
    expect(s.features).toEqual(["watch", "defend"]);
    expect(s.license).toEqual({
      license_id: "0f6b8a52-3c1d-4e7a-9b2f-6d4c8e1a7b30",
      kid: KID[1],
      plan: "pro",
      hub_account_id: HUB,
      issued_at: iso(T0 - 10 * DAY),
      not_before: iso(T0 - 10 * DAY),
      expires_at: iso(T0 + 31 * DAY),
    });
    expect(JSON.stringify(s)).not.toContain("Example Ltd");
    expect(JSON.stringify(s)).not.toContain("production");
  });

  it(`is expiring with ${EXPIRING_DAYS} days or fewer left, from exactly ${EXPIRING_DAYS} days down to 1 s`, () => {
    expect(EXPIRING_DAYS).toBe(30);
    expect(stateOf([at(mint({ expires: T0 + 30 * DAY + S }), 0)]).state).toBe("valid");
    expect(stateOf([at(mint({ expires: T0 + 30 * DAY }), 0)]).state).toBe("expiring");
    expect(stateOf([at(mint({ expires: T0 + S }), 0)]).state).toBe("expiring");
  });

  it("is expired from now.early equal to expires_at, keeping the license it shows", () => {
    const s = stateOf([at(mint({ expires: T0 }), 2)]);
    expect(s.state).toBe("expired");
    expect(s.position).toBe(2);
    expect(s.license?.expires_at).toBe(iso(T0));
    expect(s.reason).toBeUndefined();
  });

  it("is invalid for every other failure, naming it, and carries no license fields", () => {
    const good = mint();
    const tampered = `${good.slice(0, -4)}AAAA`;
    const cases: [InstalledLicense[], LicenseKeyListResult, string][] = [
      [[at("garbage", 0)], KEYS, "malformed"],
      [[at(tampered, 0)], KEYS, "bad_signature"],
      [[at(good, 0)], ONLY_KEY_2, "unknown_key"],
      [[at(mint({ issued: Date.parse(KEY_NOT_AFTER) + S, expires: T0 + 900 * DAY }), 0)], KEYS, "key_retired"],
      [[at(mint({ notBefore: T0 + S }), 0)], KEYS, "not_yet_valid"],
    ];
    for (const [installed, keys, reason] of cases) {
      const s = stateOf(installed, now(T0), keys);
      expect(s, reason).toEqual({ state: "invalid", reason, position: 0 });
    }
  });

  it("is invalid(keys_unusable) for every license when the key list is unusable", () => {
    const unusable: LicenseKeyListResult[] = [
      parseLicenseKeys("not a list"),
      parseLicenseKeys([]),
      parseLicenseKeys(keyList({ 1: KEY_NOT_AFTER, 2: null })),
    ];
    for (const keys of unusable) {
      expect(stateOf([at(mint(), 3)], now(T0), keys)).toEqual({
        state: "invalid",
        reason: "keys_unusable",
        position: 3,
      });
      expect(stateOf([], now(T0), keys)).toEqual({ state: "unlicensed" });
    }
  });

  it("refuses a key with no horizon, an empty list and a list that does not parse", () => {
    expect(usableLicenseKeys(KEYS)).not.toBeNull();
    expect(usableLicenseKeys(parseLicenseKeys([]))).toBeNull();
    expect(usableLicenseKeys(parseLicenseKeys({ keys: 1 }))).toBeNull();
    expect(usableLicenseKeys(parseLicenseKeys(keyList({ 1: null, 2: KEY_NOT_AFTER })))).toBeNull();
  });
});

describe("binding", () => {
  it("accepts a license bound to no account, and shows it as unbound", () => {
    const s = stateOf([at(mint({ hub: null }), 0)]);
    expect(s.state).toBe("valid");
    expect(s.license?.hub_account_id).toBeNull();
  });

  it("is invalid(wrong_hub_account) when a bound license names another hub", () => {
    expect(stateOf([at(mint({ hub: OTHER_HUB }), 0)])).toEqual({
      state: "invalid",
      reason: "wrong_hub_account",
      position: 0,
    });
  });

  it("is invalid(wrong_hub_account) when the run's STS account is not the bound hub", () => {
    const binding = { genesis_hub_account_id: HUB, sts_account_id: OTHER_HUB };
    expect(stateOf([at(mint(), 0)], now(T0), KEYS, binding).reason).toBe("wrong_hub_account");
    expect(stateOf([at(mint({ hub: null }), 0)], now(T0), KEYS, binding).state).toBe("valid");
  });

  it("checks only the genesis hub when the STS account is not known", () => {
    const binding = { genesis_hub_account_id: HUB, sts_account_id: null };
    expect(stateOf([at(mint(), 0)], now(T0), KEYS, binding).state).toBe("valid");
    expect(stateOf([at(mint({ hub: OTHER_HUB }), 0)], now(T0), KEYS, binding).reason).toBe("wrong_hub_account");
  });

  it("puts a wrong account ahead of expiry: an expired license for another hub is invalid", () => {
    expect(stateOf([at(mint({ hub: OTHER_HUB, expires: T0 - DAY }), 0)]).reason).toBe("wrong_hub_account");
  });

  it("refuses a malformed binding as a caller's mistake", () => {
    for (const bad of [
      { genesis_hub_account_id: "12345678901", sts_account_id: null },
      { genesis_hub_account_id: HUB, sts_account_id: "x" },
    ]) {
      expect(() => licenseStatus([], KEYS, bad, now(T0))).toThrow(RangeError);
    }
  });
});

describe("selection", () => {
  it("takes the latest expires_at among the licenses that verify", () => {
    const a = at(mint({ expires: T0 + 100 * DAY, id: "00000000-0000-4000-8000-00000000000a" }), 1);
    const b = at(mint({ expires: T0 + 200 * DAY, id: "00000000-0000-4000-8000-00000000000b" }), 0);
    expect(stateOf([a, b]).license?.license_id).toBe("00000000-0000-4000-8000-00000000000b");
    expect(stateOf([b, a]).position).toBe(0);
  });

  // Features now rank before expiry, so the tie uses equal features.
  it("breaks a tie on expires_at by the higher position", () => {
    const e = T0 + 100 * DAY;
    const a = at(mint({ expires: e, features: ["defend"], id: "00000000-0000-4000-8000-00000000000a" }), 5);
    const b = at(mint({ expires: e, features: ["defend"], id: "00000000-0000-4000-8000-00000000000b" }), 9);
    expect(stateOf([a, b]).position).toBe(9);
    expect(stateOf([b, a]).position).toBe(9);
  });

  it("keeps a verifying license over a later-expiring one that does not verify", () => {
    const good = at(mint({ expires: T0 + 40 * DAY }), 0);
    const foreign = at(mint({ hub: OTHER_HUB, expires: T0 + 300 * DAY }), 7);
    const unknown = at(mint({ key: 2, expires: T0 + 300 * DAY }), 8);
    const s = stateOf([good, foreign, unknown], now(T0), parseLicenseKeys(keyList().slice(0, 1)));
    expect(s.state).toBe("valid");
    expect(s.position).toBe(0);
  });

  it("shows the expired license with the latest expiry, over any invalid one", () => {
    const older = at(mint({ expires: T0 - 20 * DAY }), 3);
    const newer = at(mint({ expires: T0 - 10 * DAY }), 1);
    const junk = at("WDL1.x.y", 9);
    expect(stateOf([older, newer, junk])).toMatchObject({ state: "expired", position: 1 });
  });

  it("names the invalid license at the highest position when nothing verifies or has expired", () => {
    expect(stateOf([at("WDL1.x.y", 2), at("nope", 6)])).toEqual({ state: "invalid", reason: "malformed", position: 6 });
  });

  it(
    "gives the same answer whatever order the licenses come in",
    () => {
      property({ seed: 2001, runs: 300 }, (rand) => {
        const list = randomLicenses(rand, rand.int(1, 6));
        const shuffled = [...list].sort(() => (rand.chance(0.5) ? 1 : -1));
        expect(stateOf(shuffled)).toEqual(stateOf(list));
      });
    },
    PROPERTY_TIMEOUT_MS,
  );

  // A license with more features is shown even when it is expiring and another is valid,
  // so valid can read as expiring after an install; what may never drop is an entitlement or a feature, and outside the
  // two good states the rank.
  it(
    "never removes an entitlement and never lowers a state that grants none when a license is added (2,000 histories)",
    () => {
      property({ seed: 2002, runs: 2_000 }, (rand) => {
        const list = randomLicenses(rand, rand.int(0, 5));
        const n = randomNow(rand);
        const before = stateOf(list, n);
        const added = randomLicenses(rand, 1, 100)[0] as InstalledLicense;
        expectNoLoss(before, stateOf([...list, added], n));
      });
    },
    PROPERTY_TIMEOUT_MS,
  );

  it("orders the states valid, expiring, expired, invalid, unlicensed", () => {
    const order: LicenseState[] = ["valid", "expiring", "expired", "invalid", "unlicensed"];
    for (let i = 1; i < order.length; i += 1) {
      expect(LICENSE_STATE_RANK[order[i - 1] as LicenseState]).toBeGreaterThan(
        LICENSE_STATE_RANK[order[i] as LicenseState],
      );
    }
  });
});

describe("safe time", () => {
  it("judges every license at now.early: a clock forged far forward leaves a valid license valid", () => {
    const license = at(mint({ expires: T0 + 100 * DAY }), 0);
    const forged = licenseStatus([license], KEYS, BINDING, now(T0, T0 + 3_650 * DAY));
    expect(forged.status.state).toBe("valid");
    expect(forged.decisive).toEqual(["license_expired"]);
  });

  it("does not count a license as started until now.early reaches not_before, and names the question", () => {
    const license = at(mint({ notBefore: T0 + 60 * S }), 0);
    const r = licenseStatus([license], KEYS, BINDING, now(T0, T0 + 120 * S));
    expect(r.status).toEqual({ state: "invalid", reason: "not_yet_valid", position: 0 });
    expect(r.decisive).toEqual(["license_started"]);
  });

  it("asks no clock question of a license whose window did not decide its state", () => {
    const retiredIssue = Date.parse(KEY_NOT_AFTER) + S;
    const retired = at(mint({ issued: retiredIssue, notBefore: T0 + 60 * S, expires: T0 + 900 * DAY }), 0);
    const foreign = at(mint({ hub: OTHER_HUB, notBefore: T0 + 60 * S }), 1);
    const r = licenseStatus([retired, foreign], KEYS, BINDING, now(T0, T0 + 120 * S));
    expect(r.status.state).toBe("invalid");
    expect(r.decisive).toEqual([]);
  });

  it("raises no decisive question when both readings agree", () => {
    const r = licenseStatus([at(mint(), 0)], KEYS, BINDING, now(T0, T0 + 60 * S));
    expect(r.decisive).toEqual([]);
  });

  it(
    "gives the state at {early, late} equal to the state at {early, early} (P15, 2,000 cases)",
    () => {
      property({ seed: 2003, runs: 2_000 }, (rand) => {
        const list = randomLicenses(rand, rand.int(0, 4));
        const n = randomNow(rand);
        expect(stateOf(list, n)).toEqual(stateOf(list, now(n.early)));
      });
    },
    PROPERTY_TIMEOUT_MS,
  );

  it("refuses a malformed now as a caller's mistake", () => {
    for (const bad of [now(T0 + S, T0), now(T0 + 1), { early: Number.NaN, late: T0 }]) {
      expect(() => licenseStatus([], KEYS, BINDING, bad as Now)).toThrow(RangeError);
    }
  });

  it("refuses a malformed installed list as a caller's mistake", () => {
    for (const bad of [[{ text: 1, position: 0 }], [{ text: "x", position: -1 }], [{ text: "x", position: 1.5 }]]) {
      expect(() => licenseStatus(bad as unknown as InstalledLicense[], KEYS, BINDING, now(T0))).toThrow(RangeError);
    }
  });

  it("judges the gate at a record's LastModified, the time AWS set", () => {
    const license = at(mint({ issued: T0 - 50 * DAY, expires: T0 + 10 * DAY }), 0);
    expect(licenseStatusAtRecord([license], KEYS, BINDING, aws(T0)).state).toBe("expiring");
    expect(licenseStatusAtRecord([license], KEYS, BINDING, aws(T0 + 10 * DAY)).state).toBe("expired");
    expect(licenseStatusAtRecord([license], KEYS, BINDING, aws(T0 - 40 * DAY)).state).toBe("valid");
    expect(licenseStatusAtRecord([license], KEYS, BINDING, aws(T0 - 51 * DAY)).reason).toBe("not_yet_valid");
    expect(() => licenseStatusAtRecord([license], KEYS, BINDING, aws(Number.NaN))).toThrow(RangeError);
  });
});

// The design's table, written out again by hand. P9: the gate equals it.
const TABLE: Record<LicenseState, { watch: true; exempt: true; licensed: boolean; defend: boolean }> = {
  valid: { watch: true, exempt: true, licensed: true, defend: true },
  expiring: { watch: true, exempt: true, licensed: true, defend: true },
  expired: { watch: true, exempt: true, licensed: false, defend: false },
  unlicensed: { watch: true, exempt: true, licensed: false, defend: false },
  invalid: { watch: true, exempt: true, licensed: false, defend: false },
};

describe("what each state enables", () => {
  const states = Object.keys(TABLE) as LicenseState[];

  it("matches the design's table, with Defend only when the license carries the defend feature", () => {
    for (const state of states) {
      for (const features of [["defend"], ["watch"], ["watch", "proof"], [], undefined]) {
        const s = { state, ...(features === undefined ? {} : { features }) } as LicenseStatus;
        const row = TABLE[state];
        const hasDefend = features?.includes("defend") === true;
        // Proof publishing follows Defend (derived) or a `proof` feature by name, on a licence Defend would honour.
        const hasProof = hasDefend || features?.includes("proof") === true;
        expect(entitlementsOf(s), `${state} ${features}`).toEqual({
          watch: true,
          policy_writes: row.licensed,
          defend: row.defend && hasDefend,
          proof: row.defend && hasProof,
        });
        const gate = (need: LicenseNeed): boolean => licenseAdmits(need, s).ok;
        expect(gate("none"), state).toBe(row.exempt);
        expect(gate("license"), state).toBe(row.licensed);
        expect(gate("defend"), `${state} ${features}`).toBe(row.defend && hasDefend);
        expect(gate("proof"), `${state} ${features}`).toBe(row.defend && hasProof);
      }
    }
  });

  it("refuses with the one word unlicensed", () => {
    expect(licenseAdmits("license", { state: "expired" })).toEqual({ ok: false, reason: "unlicensed" });
    expect(licenseAdmits("defend", { state: "valid", features: ["watch"] })).toEqual({
      ok: false,
      reason: "unlicensed",
    });
    expect(licenseAdmits("none", { state: "invalid", reason: "bad_signature" })).toEqual({ ok: true });
  });

  it("keeps the watch on for every status (10,000 statuses)", () => {
    property({ seed: 2004, runs: 10_000 }, (rand) => {
      const s = randomStatus(rand);
      expect(entitlementsOf(s).watch).toBe(true);
      expect(licenseAdmits("none", s).ok).toBe(true);
    });
  });

  it(
    "keeps the watch on for every status the kernel computes",
    () => {
      property({ seed: 2005, runs: 500 }, (rand) => {
        expect(entitlementsOf(stateOf(randomLicenses(rand, rand.int(0, 3)), randomNow(rand))).watch).toBe(true);
      });
    },
    PROPERTY_TIMEOUT_MS,
  );
});

describe("license.install", () => {
  it("admits a license that verifies at the record's LastModified, valid or expiring", () => {
    expect(checkLicenseInstall(mint(), KEYS, HUB, aws(T0))).toMatchObject({ ok: true, license: { kid: KID[1] } });
    expect(checkLicenseInstall(mint({ expires: T0 + DAY }), KEYS, HUB, aws(T0)).ok).toBe(true);
    expect(checkLicenseInstall(mint({ hub: null }), KEYS, HUB, aws(T0)).ok).toBe(true);
  });

  it("refuses one that has expired, has not started, or fails, by name", () => {
    expect(checkLicenseInstall(mint({ expires: T0 }), KEYS, HUB, aws(T0))).toEqual({ ok: false, reason: "expired" });
    expect(checkLicenseInstall(mint({ notBefore: T0 + S }), KEYS, HUB, aws(T0))).toEqual({
      ok: false,
      reason: "not_yet_valid",
    });
    expect(checkLicenseInstall("WDL1.a.b", KEYS, HUB, aws(T0))).toEqual({ ok: false, reason: "bad_payload" });
    expect(checkLicenseInstall(mint(), ONLY_KEY_2, HUB, aws(T0))).toEqual({ ok: false, reason: "unknown_key" });
  });

  it("refuses a license bound to another account than the genesis hub", () => {
    expect(checkLicenseInstall(mint({ hub: OTHER_HUB }), KEYS, HUB, aws(T0))).toEqual({
      ok: false,
      reason: "wrong_hub_account",
    });
  });

  it("refuses everything when the key list is unusable", () => {
    expect(checkLicenseInstall(mint(), parseLicenseKeys([]), HUB, aws(T0))).toEqual({
      ok: false,
      reason: "keys_unusable",
    });
  });
});

describe("a degraded fold keeps the last known good license (P16)", () => {
  const lkg = [at(mint({ expires: T0 + 200 * DAY }), 3)];

  it("uses the fold's own licenses when it is not degraded", () => {
    const fresh = [at(mint({ expires: T0 + 20 * DAY }), 5)];
    expect(licensesForFold({ degraded: false, installed: fresh }, lkg)).toEqual(fresh);
  });

  it("keeps the last known good when the fold is degraded and reads nothing", () => {
    const kept = licensesForFold({ degraded: true, installed: [] }, lkg);
    expect(stateOf(kept)).toEqual(stateOf(lkg));
  });

  it("adds readable installs on top, never fewer than the last known good, each once", () => {
    const readable = [at(mint({ expires: T0 + 300 * DAY }), 7), lkg[0] as InstalledLicense];
    const kept = licensesForFold({ degraded: true, installed: readable }, lkg);
    expect(kept.map((l) => l.position)).toEqual([3, 7]);
    expect(stateOf(kept).position).toBe(7);
  });

  it("is evaluated at now.early like any other: the last known good still expires with time", () => {
    const kept = licensesForFold({ degraded: true, installed: [] }, lkg);
    expect(stateOf(kept, now(T0 + 200 * DAY)).state).toBe("expired");
  });

  it("starts from nothing when there is no last known good yet", () => {
    expect(licensesForFold({ degraded: true, installed: [] }, null)).toEqual([]);
  });

  // The selection property above.
  it(
    "never gives less than the last known good, whatever the degraded fold could read (1,000 cases)",
    () => {
      property({ seed: 2006, runs: 1_000 }, (rand) => {
        const good = randomLicenses(rand, rand.int(0, 3));
        const readable = randomLicenses(rand, rand.int(0, 3), 50);
        const n = randomNow(rand);
        expectNoLoss(stateOf(good, n), stateOf(licensesForFold({ degraded: true, installed: readable }, good), n));
      });
    },
    PROPERTY_TIMEOUT_MS,
  );
});

describe("the status", () => {
  it("is frozen, so no reader can change the state it was handed", () => {
    const s = stateOf([at(mint(), 0)]);
    expect(Object.isFrozen(s)).toBe(true);
    expect(Object.isFrozen(s.license)).toBe(true);
    expect(Object.isFrozen(s.features)).toBe(true);
  });

  it("never carries text from a license that did not verify", () => {
    const hostile = mint({ licensee: "<img src=x>" }).replace(/\.[^.]+$/, ".AAAA");
    expect(JSON.stringify(stateOf([at(hostile, 0)]))).not.toContain("img");
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Generators

function expectNoLoss(before: LicenseStatus, after: LicenseStatus): void {
  const b = entitlementsOf(before);
  const a = entitlementsOf(after);
  if (b.policy_writes) expect(a.policy_writes).toBe(true);
  if (b.defend) expect(a.defend).toBe(true);
  if (!b.policy_writes)
    expect(LICENSE_STATE_RANK[after.state]).toBeGreaterThanOrEqual(LICENSE_STATE_RANK[before.state]);
}

function randomNow(rand: Rand): Now {
  const early = T0 + rand.int(-400, 400) * DAY + rand.int(0, 86_399) * S;
  const late = early + (rand.chance(0.3) ? 0 : rand.int(0, 3) === 0 ? rand.int(0, 1_000) * DAY : rand.int(0, 600) * S);
  return now(early, late);
}

function randomLicenses(rand: Rand, count: number, firstPosition = 0): InstalledLicense[] {
  const out: InstalledLicense[] = [];
  for (let i = 0; i < count; i += 1) {
    const kind = rand.int(0, 9);
    const issued = T0 + rand.int(-500, 300) * DAY;
    const spec: Spec = {
      key: rand.chance(0.8) ? 1 : 2,
      issued,
      notBefore: issued + rand.int(-2, 2) * DAY,
      expires: issued + rand.int(1, 400) * DAY,
      hub: rand.pick([HUB, HUB, null, OTHER_HUB]),
      features: rand.chance(0.5) ? ["defend"] : [],
      id: `00000000-0000-4000-8000-${String(rand.int(0, 999_999_999_999)).padStart(12, "0")}`,
    };
    let text = mint(spec);
    if (kind === 0) text = text.replace(/\.[^.]+$/, ".AAAA");
    if (kind === 1) text = "garbage";
    out.push(at(text, firstPosition + i));
  }
  return out;
}

function randomStatus(rand: Rand): LicenseStatus {
  const state = rand.pick<LicenseState>(["valid", "expiring", "expired", "unlicensed", "invalid"]);
  const features = rand.chance(0.2)
    ? undefined
    : Array.from({ length: rand.int(0, 3) }, () => rand.pick(["defend", "watch", "DEFEND", "", "defend "]));
  return features === undefined ? { state } : { state, features };
}
