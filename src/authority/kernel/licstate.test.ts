import { createHash, createPrivateKey, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import { keeperId, DAY as LDAY, Ledger, iso as liso, MIN, newKey, S } from "../../testing/authority-ledger.js";
import { property, type Rand } from "../../testing/rng.js";
import { canon } from "./canon.js";
import type { Now } from "./clock.js";
import { fold } from "./fold.js";
import { parseLicenseKeys } from "./license.js";
import {
  type Entitlements,
  entitlementsOf,
  type InstalledLicense,
  LICENSE_STATE_RANK,
  type LicenseBinding,
  licenseAdmits,
  licenseAdmitsRenewal,
  licenseStatus,
  licenseStatusAtRecord,
  licensesForFold,
  policyChangeLicenseExempt,
} from "./licstate.js";
import { evaluateChange, type PolicyContext, policyLicenseNeed, valueSha256 } from "./policykeys.js";
import type { Json } from "./strictjson.js";

// Licence selection per feature.
//
// The earlier selection picked one licence by state, then latest expiry. A free Watch licence that expired later
// than a Defend licence then switched Defend off, and `license.install` is restraint any key may sign, a frozen one
// included. The rule now:
//   - a feature is on when any installed licence that carries it is `valid` or `expiring` at `now.early`;
//   - the status shown is the best licence among those that carry the most features;
//   - installing a licence never removes a feature;
//   - the kernel reads `features` only, never the plan id.

const DAY = 86_400_000;
const T0 = Date.UTC(2026, 9, 3, 12, 0, 0);
const HUB = "123456789012";

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const PRIV = createPrivateKey({
  key: Buffer.concat([
    PKCS8_ED25519_PREFIX,
    createHash("sha256").update("wardensec wdl1 test vector key 1", "utf8").digest(),
  ]),
  format: "der",
  type: "pkcs8",
});
const KID = "wd-test-0000000000000001";
const KEYS = parseLicenseKeys([
  {
    kid: KID,
    alg: "Ed25519",
    public_key: "lZ6QB4BG_WKY14MnVLJ6qpSVPOA3aisStyx6DxEtU74",
    not_after: "2028-10-02T00:00:00Z",
  },
]);
const BINDING: LicenseBinding = { genesis_hub_account_id: HUB, sts_account_id: HUB };
const iso = (ms: number): string => new Date(ms).toISOString().replace(".000Z", "Z");
const now = (early: number, late: number = early): Now => ({ early, late });

const WATCH = ["watch"];
const DEFEND = ["watch", "defend"];

interface Spec {
  plan?: string;
  features?: string[];
  issued?: number;
  expires?: number;
  id?: number;
}

function mint(spec: Spec = {}): string {
  const issued = spec.issued ?? T0 - 10 * DAY;
  const payload = {
    v: 1,
    kid: KID,
    license_id: `00000000-0000-4000-8000-${String(spec.id ?? 1).padStart(12, "0")}`,
    account_id: "a3e9c2d4-7b16-4f08-8c5a-2e9d1b6f4a73",
    licensee: "Example Ltd",
    estate: "production",
    hub_account_id: HUB,
    plan: spec.plan ?? "watch",
    features: spec.features ?? WATCH,
    issued_at: iso(issued),
    not_before: iso(issued),
    expires_at: iso(spec.expires ?? issued + 365 * DAY),
  };
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = sign(null, Buffer.from(`WDL1.${body}`), PRIV).toString("base64url");
  return `WDL1.${body}.${sig}`;
}

const at = (text: string, position: number): InstalledLicense => ({ text, position });

// Each case signs and verifies Ed25519 licences; on a loaded machine the default 5 s is not enough for thousands.
const PROPERTY_TIMEOUT_MS = 60_000;
const stateOf = (installed: readonly InstalledLicense[], n: Now = now(T0)) =>
  licenseStatus(installed, KEYS, BINDING, n).status;
const rights = (installed: readonly InstalledLicense[], n: Now = now(T0)): Entitlements =>
  entitlementsOf(stateOf(installed, n));

const defendEarly = (expires: number, position = 0, id = 1) =>
  at(mint({ plan: "defend-early", features: DEFEND, expires, id }), position);
const watchFree = (expires: number, position = 1, id = 2) =>
  at(mint({ plan: "watch", features: WATCH, expires, id }), position);

describe("a later licence never removes a feature a valid one grants", () => {
  it("keeps Defend on when a free Watch licence that expires later is installed after it (finding 13.1 #6)", () => {
    const defend = defendEarly(T0 + 100 * DAY, 0);
    const watch = watchFree(T0 + 365 * DAY, 1);
    expect(rights([defend])).toEqual({ watch: true, policy_writes: true, defend: true, proof: true });
    expect(rights([defend, watch])).toEqual({ watch: true, policy_writes: true, defend: true, proof: true });
    expect(licenseAdmits("defend", stateOf([defend, watch]))).toEqual({ ok: true });
  });

  it("shows the licence with the most features, not the one that expires last", () => {
    const s = stateOf([defendEarly(T0 + 100 * DAY, 0), watchFree(T0 + 365 * DAY, 1)]);
    expect(s).toMatchObject({ state: "valid", position: 0, license: { plan: "defend-early" } });
    expect(s.features).toEqual(["watch", "defend"]);
  });

  it("holds at a record's LastModified as well, where the kernel's gate reads it", () => {
    const s = licenseStatusAtRecord(
      [defendEarly(T0 + 100 * DAY, 0), watchFree(T0 + 365 * DAY, 1)],
      KEYS,
      BINDING,
      T0 as never,
    );
    expect(licenseAdmits("defend", s).ok).toBe(true);
  });

  it("shows an expiring Defend licence over a valid Watch one, so the reader sees what stops and when", () => {
    const s = stateOf([defendEarly(T0 + 10 * DAY, 0), watchFree(T0 + 365 * DAY, 1)]);
    expect(s).toMatchObject({ state: "expiring", position: 0 });
    expect(entitlementsOf(s)).toEqual({ watch: true, policy_writes: true, defend: true, proof: true });
  });

  it("switches Defend off when the Defend licence expires, and keeps changes on under the Watch licence", () => {
    const list = [defendEarly(T0 + 10 * DAY, 0), watchFree(T0 + 365 * DAY, 1)];
    const later = now(T0 + 10 * DAY);
    expect(rights(list, later)).toEqual({ watch: true, policy_writes: true, defend: false, proof: false });
    expect(stateOf(list, later)).toMatchObject({ state: "valid", position: 1, license: { plan: "watch" } });
    expect(stateOf(list, later).features).toEqual(["watch"]);
  });

  it("never counts an expired licence's features", () => {
    const s = stateOf([defendEarly(T0 - DAY, 0)]);
    expect(s.state).toBe("expired");
    expect(entitlementsOf(s)).toEqual({ watch: true, policy_writes: false, defend: false, proof: false });
  });

  it("turns on every feature any valid or expiring licence carries", () => {
    const a = at(mint({ features: ["watch", "alpha"], id: 3 }), 0);
    const b = at(mint({ features: ["watch", "defend"], id: 4, expires: T0 + 5 * DAY }), 1);
    const s = stateOf([a, b]);
    expect([...(s.features ?? [])].sort()).toEqual(["alpha", "defend", "watch"]);
    expect(entitlementsOf(s).defend).toBe(true);
  });

  it("counts a feature listed twice once when choosing the licence to show", () => {
    const padded = at(mint({ features: ["watch", "watch", "watch"], id: 5, expires: T0 + 300 * DAY }), 1);
    const defend = defendEarly(T0 + 100 * DAY, 0);
    expect(stateOf([padded, defend]).position).toBe(0);
    expect(stateOf([padded, defend]).features).toEqual(["watch", "defend"]);
  });

  it("breaks a tie on feature count by state, then the latest expiry, then the higher position", () => {
    const valid = defendEarly(T0 + 200 * DAY, 0, 6);
    const expiring = defendEarly(T0 + 20 * DAY, 1, 7);
    const latest = defendEarly(T0 + 300 * DAY, 2, 8);
    expect(stateOf([valid, expiring]).position).toBe(0);
    expect(stateOf([valid, expiring, latest]).position).toBe(2);
    const same = defendEarly(T0 + 300 * DAY, 3, 9);
    expect(stateOf([latest, same]).position).toBe(3);
  });
});

describe("the Defend renewal grace survives every other licence", () => {
  const HOUR = 3_600_000;
  const defendExpired = (expires: number, position = 0, id = 21) =>
    at(mint({ plan: "defend", features: DEFEND, expires, id }), position);

  it("admits a renewal inside grace when a valid Watch licence shadows the expired Defend licence", () => {
    const defend = defendExpired(T0 - 24 * HOUR, 0, 21);
    const watch = watchFree(T0 + 100 * DAY, 1, 22);
    const s = stateOf([defend, watch]);
    expect(s).toMatchObject({ state: "valid", position: 1 });
    expect(entitlementsOf(s).defend).toBe(false);
    expect(licenseAdmits("defend", s)).toEqual({ ok: false, reason: "unlicensed" });
    expect(s.defend_expired_at).toBe(iso(T0 - 24 * HOUR));
    expect(licenseAdmitsRenewal(s, now(T0))).toEqual({ ok: true });
  });

  it("admits a renewal inside grace when a later-expiring Watch licence is the one shown as expired", () => {
    const defend = defendExpired(T0 - 24 * HOUR, 0, 23);
    const watch = at(mint({ plan: "watch", features: WATCH, expires: T0 - 12 * HOUR, id: 24 }), 1);
    const s = stateOf([defend, watch]);
    expect(s).toMatchObject({ state: "expired", position: 1 });
    expect(s.features).toEqual(["watch"]);
    expect(s.defend_expired_at).toBe(iso(T0 - 24 * HOUR));
    expect(licenseAdmitsRenewal(s, now(T0))).toEqual({ ok: true });
  });

  it("uses the latest expired Defend licence when several have expired", () => {
    const older = defendExpired(T0 - 100 * HOUR, 0, 25);
    const newer = defendExpired(T0 - 10 * HOUR, 2, 26);
    const watch = watchFree(T0 + 100 * DAY, 1, 27);
    const s = stateOf([older, newer, watch]);
    expect(s.defend_expired_at).toBe(iso(T0 - 10 * HOUR));
    expect(licenseAdmitsRenewal(s, now(T0))).toEqual({ ok: true });
  });

  it("refuses past the 72-hour grace, at the boundary included, even with a valid Watch licence", () => {
    const atBoundary = stateOf([defendExpired(T0 - 72 * HOUR, 0, 28), watchFree(T0 + 100 * DAY, 1, 29)]);
    expect(licenseAdmitsRenewal(atBoundary, now(T0))).toEqual({ ok: false, reason: "unlicensed" });
    const past = stateOf([defendExpired(T0 - 73 * HOUR, 0, 30), watchFree(T0 + 100 * DAY, 1, 31)]);
    expect(licenseAdmitsRenewal(past, now(T0))).toEqual({ ok: false, reason: "unlicensed" });
    const justInside = stateOf([defendExpired(T0 - 71 * HOUR, 0, 32), watchFree(T0 + 100 * DAY, 1, 33)]);
    expect(licenseAdmitsRenewal(justInside, now(T0))).toEqual({ ok: true });
  });

  it("reads the grace on the early clock, so a forged late reading cannot end it early", () => {
    const s = stateOf([defendExpired(T0 - HOUR, 0, 34), watchFree(T0 + 100 * DAY, 1, 35)]);
    expect(licenseAdmitsRenewal(s, now(T0, T0 + 100 * HOUR))).toEqual({ ok: true });
    const expiredShown = stateOf([defendExpired(T0 - HOUR, 0, 36)]);
    expect(licenseAdmitsRenewal(expiredShown, now(T0, T0 + 100 * HOUR))).toEqual({ ok: true });
  });

  it("admits a renewal from defend_expired_at alone on a hand-built status, and fails closed without it", () => {
    const base = { state: "valid", position: 1, features: WATCH } as const;
    expect(licenseAdmitsRenewal({ ...base, defend_expired_at: iso(T0 - HOUR) }, now(T0))).toEqual({ ok: true });
    expect(licenseAdmitsRenewal({ ...base, defend_expired_at: iso(T0 - 73 * HOUR) }, now(T0))).toEqual({
      ok: false,
      reason: "unlicensed",
    });
    expect(licenseAdmitsRenewal({ ...base, defend_expired_at: "not-a-time" }, now(T0))).toEqual({
      ok: false,
      reason: "unlicensed",
    });
    expect(licenseAdmitsRenewal({ state: "valid", features: WATCH }, now(T0))).toEqual({
      ok: false,
      reason: "unlicensed",
    });
  });
});

describe("the kernel reads features, never the plan id", () => {
  it("gives no Defend to a licence named defend that does not carry the feature", () => {
    expect(rights([at(mint({ plan: "defend", features: WATCH }), 0)]).defend).toBe(false);
  });

  it("gives Defend to any plan id that carries the feature, a retired or unknown one included", () => {
    for (const plan of ["community", "watch", "defend-early", "defend", "<b>x</b>"]) {
      expect(rights([at(mint({ plan, features: DEFEND }), 0)]).defend, plan).toBe(true);
    }
  });

  it("turns changes on with any valid or expiring licence, the free Watch licence included", () => {
    expect(rights([watchFree(T0 + 365 * DAY, 0)])).toEqual({
      watch: true,
      policy_writes: true,
      defend: false,
      proof: false,
    });
    expect(rights([at(mint({ plan: "community", features: WATCH }), 0)]).policy_writes).toBe(true);
  });
});

// Proof: a private Proof run needs any licence that verifies ("license"); sealing and publishing
// need "proof", which the kernel derives from `defend` because licences already issued carry `["watch","defend"]` and
// no `proof`. The mint writes `proof` on new Defend licences, and the kernel honours it by name too.
describe("proof is derived from defend", () => {
  it("gives the existing defend-early licence (watch, defend) proof, and the free Watch licence none", () => {
    const early = stateOf([defendEarly(T0 + 100 * DAY, 0)]);
    expect(early.features).toEqual(["watch", "defend"]);
    expect(entitlementsOf(early).proof).toBe(true);
    expect(licenseAdmits("proof", early)).toEqual({ ok: true });
    const watch = stateOf([watchFree(T0 + 365 * DAY, 0)]);
    expect(entitlementsOf(watch).proof).toBe(false);
    expect(licenseAdmits("proof", watch)).toEqual({ ok: false, reason: "unlicensed" });
    // A private run needs only a licence that verifies: the free Watch licence starts one.
    expect(licenseAdmits("license", watch)).toEqual({ ok: true });
  });

  it("honors proof carried by name, and never on a licence that is not valid or expiring", () => {
    expect(rights([at(mint({ features: ["watch", "proof"], id: 11 }), 0)])).toEqual({
      watch: true,
      policy_writes: true,
      defend: false,
      proof: true,
    });
    expect(entitlementsOf(stateOf([defendEarly(T0 - DAY, 0)])).proof).toBe(false);
    expect(entitlementsOf(stateOf([at(mint({ features: ["watch", "proof"], expires: T0 - DAY }), 0)])).proof).toBe(
      false,
    );
    expect(entitlementsOf(stateOf([])).proof).toBe(false);
    expect(licenseAdmits("proof", stateOf([]))).toEqual({ ok: false, reason: "unlicensed" });
  });

  it("reads the feature, never the plan id", () => {
    expect(rights([at(mint({ plan: "defend", features: WATCH }), 0)]).proof).toBe(false);
    expect(rights([at(mint({ plan: "watch", features: DEFEND }), 0)]).proof).toBe(true);
  });
});

describe("properties", () => {
  it(
    "never removes a feature or an entitlement when a licence is added (2,000 histories)",
    () => {
      property({ seed: 1301, runs: 2_000 }, (rand) => {
        const list = randomLicenses(rand, rand.int(0, 5));
        const n = randomNow(rand);
        const before = stateOf(list, n);
        const after = stateOf([...list, ...randomLicenses(rand, 1, 100)], n);
        expectNoLoss(before, after);
      });
    },
    PROPERTY_TIMEOUT_MS,
  );

  it(
    "never removes a feature when a degraded fold reads more than the last known good (1,000 cases)",
    () => {
      property({ seed: 1302, runs: 1_000 }, (rand) => {
        const good = randomLicenses(rand, rand.int(0, 3));
        const readable = randomLicenses(rand, rand.int(0, 3), 50);
        const n = randomNow(rand);
        expectNoLoss(stateOf(good, n), stateOf(licensesForFold({ degraded: true, installed: readable }, good), n));
      });
    },
    PROPERTY_TIMEOUT_MS,
  );

  it(
    "gives the same status whatever order the licences come in (500 cases)",
    () => {
      property({ seed: 1303, runs: 500 }, (rand) => {
        const list = randomLicenses(rand, rand.int(1, 6));
        const shuffled = [...list].sort(() => (rand.chance(0.5) ? 1 : -1));
        expect(stateOf(shuffled)).toEqual(stateOf(list));
      });
    },
    PROPERTY_TIMEOUT_MS,
  );

  it(
    "has a feature on exactly when some valid or expiring licence carries it (1,000 cases)",
    () => {
      property({ seed: 1304, runs: 1_000 }, (rand) => {
        const list = randomLicenses(rand, rand.int(0, 5));
        const n = randomNow(rand);
        const s = stateOf(list, n);
        const goodAlone = list.map((l) => stateOf([l], n)).filter((x) => x.state === "valid" || x.state === "expiring");
        expect(entitlementsOf(s).defend).toBe(goodAlone.some((x) => x.features?.includes("defend")));
        expect(entitlementsOf(s).policy_writes).toBe(goodAlone.length > 0);
        // Publishing a Proof follows Defend, or a `proof` feature by name, on a good licence.
        expect(entitlementsOf(s).proof).toBe(
          goodAlone.some((x) => x.features?.includes("defend") || x.features?.includes("proof")),
        );
      });
    },
    PROPERTY_TIMEOUT_MS,
  );
});

function expectNoLoss(before: ReturnType<typeof stateOf>, after: ReturnType<typeof stateOf>): void {
  const b = entitlementsOf(before);
  const a = entitlementsOf(after);
  if (b.policy_writes) expect(a.policy_writes).toBe(true);
  if (b.defend) expect(a.defend).toBe(true);
  if (b.proof) expect(a.proof).toBe(true);
  if (b.policy_writes) for (const f of before.features ?? []) expect(after.features).toContain(f);
  // Outside the two good states the old order still holds: expired over invalid over unlicensed.
  if (!b.policy_writes)
    expect(LICENSE_STATE_RANK[after.state]).toBeGreaterThanOrEqual(LICENSE_STATE_RANK[before.state]);
}

function randomNow(rand: Rand): Now {
  const early = T0 + rand.int(-200, 400) * DAY;
  return now(early, early + rand.int(0, 3) * DAY);
}

function randomLicenses(rand: Rand, count: number, firstPosition = 0): InstalledLicense[] {
  const out: InstalledLicense[] = [];
  for (let i = 0; i < count; i += 1) {
    const issued = T0 + rand.int(-400, 100) * DAY;
    const features = rand.pick([WATCH, DEFEND, ["watch", "watch"], ["defend"], []]);
    let text = mint({
      plan: rand.pick(["watch", "defend-early", "community", "defend"]),
      features,
      issued,
      expires: issued + rand.int(1, 400) * DAY,
      id: rand.int(0, 999_999),
    });
    if (rand.chance(0.1)) text = text.replace(/\.[^.]+$/, ".AAAA");
    out.push(at(text, firstPosition + i));
  }
  return out;
}

// Adopting a vendor rule pack, and turning off or removing one's own customer rule, are
// admitted in every licence state, as `release.adopt` is. Adding a rule, making one live, raising or editing one still
// needs a licence.
describe("rule licence exemptions", () => {
  const sha = (b: string | Uint8Array) => createHash("sha256").update(b).digest("hex");
  const ruleBody = canon({ lang: "wdc1", id: "CR-001", version: 1 });
  const entry = (over: Record<string, Json> = {}): Record<string, Json> => ({
    version: 1,
    status: "live",
    severity: "medium",
    body_sha256: sha(ruleBody),
    body: ruleBody,
    preview_sha256: "a".repeat(64),
    ...over,
  });
  const pack = new TextEncoder().encode(
    canon({ v: 1, ctx: "wardensec.rulepack.v1", serial: 1, rules: [{ id: "P-001", severity: "high" }], changes: [] }),
  );
  const ctx: PolicyContext = { bodies: (h) => (h === sha(pack) ? pack : null) };
  const held = { "CR-001": entry() };

  const admitted = (change: Record<string, unknown>, before: Json, status: ReturnType<typeof stateOf>) => {
    const v = evaluateChange(change, before, ctx);
    if (!v.ok) throw new Error(v.reason);
    return licenseAdmits(policyLicenseNeed(v.row, v.class, v.license_exempt), status).ok;
  };

  const STATES = {
    expired: () => stateOf([at(mint({ expires: T0 - DAY }), 0)]),
    unlicensed: () => stateOf([]),
    invalid: () => stateOf([at(mint().replace(/\.[^.]+$/, ".AAAA"), 0)]),
  };

  for (const [name, status] of Object.entries(STATES)) {
    it(`admits turning off, removing a customer rule and adopting a pack when ${name}`, () => {
      const s = status();
      expect(s.state).toBe(name);
      const turnOff = { key: "rules.custom", op: "set", subject: "CR-001", value: entry({ status: "shadow" }) };
      expect(admitted(turnOff, held, s)).toBe(true);
      expect(admitted({ key: "rules.custom", op: "unset", subject: "CR-001" }, held, s)).toBe(true);
      const adopt = { key: "rules.vendor_pack", op: "set", value: { serial: 1, sha256: sha(pack) } };
      expect(admitted(adopt, null, s)).toBe(true);
    });

    it(`still refuses adding, raising or editing a customer rule when ${name}`, () => {
      const s = status();
      const add = { key: "rules.custom", op: "set", subject: "CR-002", value: entry({ status: "shadow" }) };
      expect(admitted(add, held, s)).toBe(false);
      const raise = { key: "rules.custom", op: "set", subject: "CR-001", value: entry({ severity: "high" }) };
      expect(admitted(raise, held, s)).toBe(false);
      const lower = { key: "rules.custom", op: "set", subject: "CR-001", value: entry({ severity: "low" }) };
      expect(admitted(lower, held, s)).toBe(false);
      // Turning off while also changing anything else is not the exemption.
      const offAndEdit = entry({ status: "shadow", preview_sha256: "b".repeat(64) });
      expect(admitted({ key: "rules.custom", op: "set", subject: "CR-001", value: offAndEdit }, held, s)).toBe(false);
      // Another detection row is not exempt either.
      expect(admitted({ key: "rules.status", op: "set", subject: "V-001", value: "live" }, {}, s)).toBe(false);
    });
  }

  it("names exactly which steps are exempt", () => {
    const step = (key: string, op: string, before: unknown, after: unknown, subject?: string) =>
      policyChangeLicenseExempt({ key, op, before, after, ...(subject === undefined ? {} : { subject }) });
    expect(step("rules.vendor_pack", "set", null, { serial: 1, sha256: "a".repeat(64) })).toBe(true);
    expect(step("rules.custom", "unset", held, {}, "CR-001")).toBe(true);
    expect(step("rules.custom", "unset", {}, {}, "CR-001")).toBe(false);
    expect(step("rules.custom", "set", held, { "CR-001": entry({ status: "shadow" }) }, "CR-001")).toBe(true);
    expect(step("rules.custom", "set", { "CR-001": entry({ status: "shadow" }) }, held, "CR-001")).toBe(false);
    expect(step("rules.custom", "set", {}, { "CR-002": entry() }, "CR-002")).toBe(false);
    expect(step("rules.status", "unset", { "V-001": "live" }, {}, "V-001")).toBe(false);
    expect(step("release.adopt", "set", null, null)).toBe(false);
  });

  it("through the fold: an unlicensed install turns off and removes its own rule, but cannot add one", () => {
    const K1 = keeperId(1);
    const L = new Ledger();
    const a = newKey(K1);
    const value = entry();
    L.genesis([a], undefined, { policy: [{ key: "rules.custom", op: "set", subject: "CR-001", value }] });
    const quiet = (before: Json, after: Json) => ({
      class: "quiet",
      before_sha256: valueSha256(before),
      after_sha256: valueSha256(after),
      basis: { run_id: "run-2026-10-03", report_hash: "e".repeat(64) },
    });
    const off = { "CR-001": entry({ status: "shadow" }) };
    const lm = L.t + MIN;
    const created = Math.floor((lm - 10 * S) / S) * S;
    const turnOff = L.put(
      "policy.change",
      K1,
      {
        change: { key: "rules.custom", op: "set", subject: "CR-001", value: off["CR-001"] },
        effect: quiet(held, off),
        reason: "Too noisy.",
        expires: liso(created + 30 * LDAY),
      },
      { key: a, lm, created },
    );
    const add = L.put(
      "policy.change",
      K1,
      {
        change: { key: "rules.custom", op: "set", subject: "CR-002", value: entry({ status: "shadow" }) },
        effect: {
          class: "loud",
          before_sha256: valueSha256(held),
          after_sha256: valueSha256({ ...held, "CR-002": entry({ status: "shadow" }) }),
        },
        reason: "More.",
      },
      { key: a, refused: true },
    );
    L.wait(LDAY);
    const s = fold(L.input(), L.now());
    expect(s.license.state).toBe("unlicensed");
    expect(s.refused.find((r) => r.body_sha256 === turnOff.body_sha256)).toBeUndefined();
    expect(s.refused.find((r) => r.body_sha256 === add.body_sha256)?.reason).toBe("unlicensed");
    expect(s.policy["rules.custom"]).toEqual(off);
  });
});
