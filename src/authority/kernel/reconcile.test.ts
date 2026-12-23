import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import { AUTHORITY_CTX, KIND_CLASSES, linkKindsOf } from "./body.js";
import { canon } from "./canon.js";
import {
  countDefendAct,
  FLOORS,
  HOLD_ROWS,
  holdSeconds,
  isPairClass,
  lockRow,
  lockSeconds,
  STANDDOWN_LAPSE_KINDS,
  standdownLapseSeconds,
} from "./classes.js";
import { formatUtcSeconds, type Now } from "./clock.js";
import { ALARM_MAIL_PARAMS, alarmMailParams, readGenesis } from "./genesis.js";
import { lockRowFor } from "./kinds/index.js";
import { readSecretStage, SECRET_STAGE_SECRETS, SECRET_STAGE_TARGETS } from "./kinds/secret-stage.js";
import {
  type LicenseState,
  type LicenseStatus,
  licenseAdmits,
  licenseAdmitsRenewal,
  RENEWAL_GRACE_HOURS,
} from "./licstate.js";
import { policyLicenseNeed } from "./policykeys.js";
import { defendStanddownState, judgeCountermand, type StanddownRecord } from "./standdown.js";
import {
  ASSERTION_ALARMS,
  AUTH_DATA_BYTES,
  type CounterMark,
  CREDENTIAL_TYPES,
  credentialMayVerify,
  SIGNING_PURPOSES,
  verifyKeeperAssertion,
} from "./webauthn.js";

// Cross-domain kernel rules reconciled between authority, Defend, distribution,
// resilience and observability designs, and additions (solo locks, the confirmation counting rule, hold bounds, and
// `min(2, K)` for decommission and below-floor adoption). One case per rule.

const S = 1000;
const H = 3600;
const D = 86_400;
const T0 = Date.UTC(2026, 9, 3, 12, 0, 0);
const now = (early: number, late = early): Now => ({ early, late });

// ---------------------------------------------------------------------------------------------------------------
// one clone code; the assertion check takes a counter floor from the Defend ledger.

describe("C5: key-clone code and counter floor", () => {
  const RP_ID = "sign.wd.example.test";
  const party = { rp_id: RP_ID, origin: `https://${RP_ID}` };
  const pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const spki = pair.publicKey.export({ type: "spki", format: "der" }).toString("base64url");
  const credentialId = Buffer.from("keeper-credential-0001").toString("base64url");

  function body(link: "prev" | "anchor", createdMs: number): string {
    const target = { seq: 7, hash: "b".repeat(64) };
    return canon({
      ctx: AUTHORITY_CTX,
      kind: link === "prev" ? "suppress" : "veto",
      instance_id: "prod-1",
      hub_account_id: "111122223333",
      generation: 1,
      epoch: 1,
      epoch_root: "a".repeat(64),
      link: link === "prev" ? { prev: target } : { anchor: target },
      created: formatUtcSeconds(createdMs),
      sign_by: formatUtcSeconds(createdMs + 900 * S),
      actor: "k_01HZX3J8K9M2N4P6Q8R0S1T2V3",
      nonce: "AAAAAAAAAAAAAAAAAAAAAA",
      note: "Signed by a keeper.",
    });
  }

  function assertion(counter: number, createdMs: number, mark: CounterMark, floor?: CounterMark, link = "prev") {
    const b = body(link as "prev" | "anchor", createdMs);
    const auth = Buffer.alloc(AUTH_DATA_BYTES);
    createHash("sha256").update(RP_ID, "utf8").digest().copy(auth, 0);
    auth[32] = 0x01 | 0x04;
    auth.writeUInt32BE(counter, 33);
    const challenge = createHash("sha256").update(b, "utf8").digest("base64url");
    const client = Buffer.from(
      JSON.stringify({ type: "webauthn.get", challenge, origin: party.origin, crossOrigin: false }),
      "utf8",
    );
    const signed = Buffer.concat([auth, createHash("sha256").update(client).digest()]);
    const signature = sign("sha256", signed, { key: pair.privateKey, dsaEncoding: "der" });
    return verifyKeeperAssertion({
      sig: {
        credential_id: credentialId,
        authenticator_data: auth.toString("base64url"),
        client_data_json: client.toString("base64url"),
        signature: signature.toString("base64url"),
      },
      body_c14n: b,
      last_modified_ms: createdMs + 60 * S,
      credential: { credential_id: credentialId, alg: -7, spki, backup_eligible: false, key_class: "device_bound" },
      mark,
      party,
      ...(floor === undefined ? {} : { counter_floor: floor }),
    });
  }

  const authorityMark: CounterMark = { last_counter: 5, last_counter_at: T0 - 2 * H * S };
  const defendFloor: CounterMark = { last_counter: 9, last_counter_at: T0 - H * S };

  it("raises one code for a clone, KEEPER_KEY_CLONED, and no suspected variant", () => {
    const codes = Object.values(ASSERTION_ALARMS).map((a) => a.code);
    expect(codes).toContain("KEEPER_KEY_CLONED");
    expect(codes.some((c) => c.includes("SUSPECTED"))).toBe(false);
  });

  it("a counter at or below the Defend ledger's maximum, on a record drafted after it, is a clone", () => {
    expect(assertion(7, T0, authorityMark)).toMatchObject({ ok: true, counter_outcome: "advanced" });
    expect(assertion(7, T0, authorityMark, defendFloor)).toEqual({ ok: false, reason: "key_cloned" });
    expect(assertion(9, T0, authorityMark, defendFloor)).toEqual({ ok: false, reason: "key_cloned" });
  });

  it("a counter above the floor advances this ledger's own mark", () => {
    const r = assertion(10, T0, authorityMark, defendFloor);
    expect(r).toMatchObject({ ok: true, counter_outcome: "advanced", mark: { last_counter: 10 } });
  });

  it("a floating record drafted before the floor landed is a second tab, and this ledger's mark stays its own", () => {
    const r = assertion(7, T0 - 2 * H * S + S, authorityMark, defendFloor, "anchor");
    expect(r).toMatchObject({ ok: true, counter_outcome: "parallel", mark: authorityMark });
  });

  it("a floor below this ledger's mark changes nothing", () => {
    const low: CounterMark = { last_counter: 2, last_counter_at: T0 };
    expect(assertion(7, T0, authorityMark, low)).toMatchObject({ ok: true, counter_outcome: "advanced" });
  });

  it("a malformed floor is the caller's mistake", () => {
    expect(() => assertion(7, T0, authorityMark, { last_counter: -1, last_counter_at: T0 })).toThrow(RangeError);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// `defend.settings` is always class `defend`.

describe("C6: defend.settings is always class defend", () => {
  it("takes one class, an exact link and the defend.settings lock: at once with two keepers, 1 h alone", () => {
    expect(KIND_CLASSES["defend.settings"]).toEqual(["defend"]);
    expect(linkKindsOf("defend.settings")).toEqual(["prev"]);
    expect(lockRowFor("defend.settings", "defend")).toBe("defend.settings");
    expect(() => lockRowFor("defend.settings", "restraint")).toThrow(RangeError);
    expect([lockSeconds("defend.settings", false), lockSeconds("defend.settings", true)]).toEqual([0, H]);
    expect(isPairClass("defend")).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Defend stand-downs lapse after 60 minutes unless cosigned and stay countermandable.

describe("C7: the lifetime of a Defend stand-down", () => {
  it("floors.json carries the lapse per kind: only the two Defend kinds lapse", () => {
    expect([...STANDDOWN_LAPSE_KINDS]).toEqual(["defend.pause", "defend.order_end"]);
    expect(standdownLapseSeconds("defend.pause")).toBe(H);
    expect(standdownLapseSeconds("defend.order_end")).toBe(H);
    expect(standdownLapseSeconds("veto")).toBeNull();
    expect(standdownLapseSeconds("credential.freeze")).toBeNull();
  });

  for (const kind of STANDDOWN_LAPSE_KINDS) {
    it(`${kind} lapses after its hour unless cosigned, and a countermand still reverses it`, () => {
      const sd = { kind, lm: T0, cosigned: false, solo: false, withdrawals: [], countermanded_at: null };
      expect(defendStanddownState(sd, now(T0 + H * S - S))).toMatchObject({ state: "standing", durable: false });
      expect(defendStanddownState(sd, now(T0 + H * S))).toMatchObject({ state: "lapsed" });
      expect(defendStanddownState({ ...sd, cosigned: true }, now(T0 + D * S))).toMatchObject({ durable: true });
      const rec: StanddownRecord = {
        kind,
        cls: "standdown",
        author: "k1",
        lm: T0,
        cosigned: false,
        repeat_of_countermanded: false,
        target: "defend",
      };
      expect(judgeCountermand(rec, { signer_keeper: "k2", lm: T0 + 2 * H * S }, false)).toEqual({ ok: true });
    });
  }
});

// ---------------------------------------------------------------------------------------------------------------
// renewals have a 72-hour grace after the license expires; new acts are refused at once.

describe("C9: renewals after a license expires", () => {
  const expiresMs = T0;
  const status = (state: LicenseState, features: readonly string[] = ["defend"]): LicenseStatus => ({
    state,
    position: 3,
    license: {
      license_id: "lic-1",
      kid: "k1",
      plan: "team",
      hub_account_id: null,
      issued_at: "2025-10-03T12:00:00Z",
      not_before: "2025-10-03T12:00:00Z",
      expires_at: formatUtcSeconds(expiresMs),
    },
    features,
  });

  it("renews a live containment for 72 hours after expiry, read on the early clock, never after", () => {
    expect(RENEWAL_GRACE_HOURS).toBe(72);
    const exp = status("expired");
    expect(licenseAdmits("defend", exp)).toEqual({ ok: false, reason: "unlicensed" });
    expect(licenseAdmitsRenewal(exp, now(expiresMs + 72 * H * S - S))).toEqual({ ok: true });
    expect(licenseAdmitsRenewal(exp, now(expiresMs + 72 * H * S))).toEqual({ ok: false, reason: "unlicensed" });
    // A clock forged forward on the late reading cannot end the grace early.
    expect(licenseAdmitsRenewal(exp, now(expiresMs + H * S, expiresMs + 100 * H * S))).toEqual({ ok: true });
  });

  it("renews in valid and expiring with the defend feature, and never without it", () => {
    expect(licenseAdmitsRenewal(status("valid"), now(T0 - D * S))).toEqual({ ok: true });
    expect(licenseAdmitsRenewal(status("expiring"), now(T0 - D * S))).toEqual({ ok: true });
    expect(licenseAdmitsRenewal(status("expired", []), now(expiresMs + S))).toEqual({
      ok: false,
      reason: "unlicensed",
    });
    expect(licenseAdmitsRenewal(status("valid", []), now(T0 - D * S))).toEqual({ ok: false, reason: "unlicensed" });
  });

  it("gives no grace in unlicensed or invalid", () => {
    expect(licenseAdmitsRenewal({ state: "unlicensed" }, now(T0))).toEqual({ ok: false, reason: "unlicensed" });
    expect(licenseAdmitsRenewal({ state: "invalid", reason: "bad_signature" }, now(T0))).toEqual({
      ok: false,
      reason: "unlicensed",
    });
  });

  it("reverts, expiry, pause and disable never consult the license", () => {
    for (const s of ["valid", "expiring", "expired", "unlicensed", "invalid"] as const) {
      expect(licenseAdmits("none", { state: s })).toEqual({ ok: true });
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------
// genesis carries no notification block; `secret.stage` stages a webhook channel's address and signing key into the
// push step's Secret in the scanner pod. The bot token and the model key stay gone.

describe("secret.stage stages webhook values into the push step", () => {
  const ok = { secret: "notify_address", value_id: "v_01HZX3J8K9M2N4P6", fingerprint: "c".repeat(64) };

  it("stages a webhook address and a signing key into the push step's Secret, its only target", () => {
    expect([...SECRET_STAGE_SECRETS]).toEqual(["notify_address", "webhook_signing_key"]);
    for (const secret of ["notify_address", "webhook_signing_key"] as const) {
      const r = readSecretStage({ ...ok, secret });
      expect(r).toEqual({ ok: true, stage: { ...ok, secret, target: SECRET_STAGE_TARGETS[secret] } });
      expect(SECRET_STAGE_TARGETS[secret]).toEqual({ pod: "scanner", secret: "wardensec-push-staged", key: secret });
    }
    expect(KIND_CLASSES["secret.stage"]).toEqual(["access"]);
    expect(lockRowFor("secret.stage", "access")).toBe("access");
  });

  it("refuses the bot token, the model key and any other shape", () => {
    const bad: unknown[] = [
      { ...ok, secret: "slack_token" },
      { ...ok, secret: "model_key" },
      { ...ok, fingerprint: "C".repeat(64) },
      { ...ok, value_id: "" },
      { ...ok, value_id: "x".repeat(65) },
      { ...ok, target: "scanner" },
      { secret: "notify_address", value_id: ok.value_id },
      null,
      [],
      "notify_address",
    ];
    for (const b of bad) expect(readSecretStage(b)).toEqual({ ok: false, reason: "bad_secret_stage" });
  });
});

// ---------------------------------------------------------------------------------------------------------------
// decommission and below-floor adoption floors are min(2, K), at once with two, solo 1 h.

describe("decommission and below-floor adoption", () => {
  it("floors.json carries both rows: at once with two keepers, 1 h alone", () => {
    for (const id of ["install.decommission", "release.adopt.below_floor"] as const) {
      expect(lockRow(id)).toEqual({ lock_s: 0, solo_lock_s: H, min_s: 0, max_s: 2 * H });
    }
  });

  it("a below-floor release.adopt waits its own row, or the widening row when it also widens", () => {
    expect(lockRowFor("release.adopt", "root", { below_floor: true })).toBe("release.adopt.below_floor");
    expect(lockRowFor("release.adopt", "root", { below_floor: true, long: true })).toBe("root.long");
    expect(lockRowFor("release.adopt", "root")).toBe("root");
    expect(isPairClass("root")).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// solo locks, the hold bounds and the confirmation counting rule.

describe("solo locks, holds and the confirmation counting rule", () => {
  it("solo locks follow 4.2 and holds never exceed 45 minutes", () => {
    expect(lockSeconds("quiet", true)).toBe(H);
    expect(lockSeconds("defend.order", true)).toBe(H);
    expect(lockSeconds("defend.disable", true)).toBe(H);
    expect(FLOORS.max_hold_min).toBe(45);
    for (const h of HOLD_ROWS) expect(holdSeconds(h)).toBeLessThanOrEqual(45 * 60);
  });

  it("a confirmation counts as its keeper's signature and as the second rendering", () => {
    // Two keepers: one signs the act, the other confirms. Two people, two touches, one second rendering, no hold.
    expect(countDefendAct({ act_keeper: "k1", confirm_keeper: "k2" }, 2)).toEqual({
      signers: 2,
      needed: 2,
      second_rendering: true,
      met: true,
      hold: false,
    });
    // The same keeper confirming their own act counts once.
    expect(countDefendAct({ act_keeper: "k1", confirm_keeper: "k1" }, 2)).toMatchObject({ signers: 1, met: false });
    // No confirmation: no second rendering, never met for an act that needs one.
    expect(countDefendAct({ act_keeper: "k1", confirm_keeper: null }, 2)).toMatchObject({
      second_rendering: false,
      met: false,
    });
    // One keeper signs both, then the hold runs.
    expect(countDefendAct({ act_keeper: "k1", confirm_keeper: "k1" }, 1)).toEqual({
      signers: 1,
      needed: 1,
      second_rendering: true,
      met: true,
      hold: true,
    });
    expect(() => countDefendAct({ act_keeper: "k1", confirm_keeper: "k2" }, 0)).toThrow(RangeError);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// an `sshsk` credential never verifies a mark batch.

describe("sshsk credentials never verify a mark batch", () => {
  it("counts an sshsk signature for Defend acts only; a passkey verifies everything", () => {
    expect([...CREDENTIAL_TYPES]).toEqual(["webauthn", "sshsk"]);
    for (const p of SIGNING_PURPOSES) expect(credentialMayVerify("webauthn", p)).toBe(true);
    expect(credentialMayVerify("sshsk", "mark_batch")).toBe(false);
    expect(credentialMayVerify("sshsk", "authority_record")).toBe(false);
    expect(credentialMayVerify("sshsk", "defend_act")).toBe(true);
    expect(() => credentialMayVerify("x509" as never, "mark_batch")).toThrow(RangeError);
    expect(() => credentialMayVerify("sshsk", "anything" as never)).toThrow(RangeError);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// narrowing a flagged row is admitted in every license state; enabling needs a valid license.

describe("narrowing what leaves without a license", () => {
  const states: LicenseState[] = ["valid", "expiring", "expired", "unlicensed", "invalid"];
  const flagged = { license_exempt_narrowing: true as const };

  it("admits a narrowing change on a flagged row in every state, with its class unchanged", () => {
    for (const state of states) {
      expect(licenseAdmits(policyLicenseNeed(flagged, "quiet"), { state }), state).toEqual({ ok: true });
    }
  });

  it("refuses enabling, and narrowing an unflagged row, without a valid license", () => {
    for (const state of ["expired", "unlicensed", "invalid"] as const) {
      expect(licenseAdmits(policyLicenseNeed(flagged, "loud"), { state }).ok, state).toBe(false);
      expect(licenseAdmits(policyLicenseNeed(flagged, "access"), { state }).ok, state).toBe(false);
      expect(licenseAdmits(policyLicenseNeed({}, "quiet"), { state }).ok, state).toBe(false);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Genesis signs the parameter snapshot, with NoticeEmail beside AlertEmail.

describe("the alarm addresses are keeper parameters signed at genesis", () => {
  it("names the two alarm-mail parameters on the hub stack", () => {
    expect(ALARM_MAIL_PARAMS).toEqual([
      { stack: "hub", name: "AlertEmail" },
      { stack: "hub", name: "NoticeEmail" },
    ]);
  });

  it("reads both from the genesis snapshot, ignoring the same names on another stack", () => {
    const facts = {
      params: [
        { stack: "hub", name: "AlertEmail", value_sha256: "a".repeat(64), shown: "alerts@example.test" },
        { stack: "edge", name: "NoticeEmail", value_sha256: "d".repeat(64), shown: "edge@example.test" },
        { stack: "hub", name: "NoticeEmail", value_sha256: "b".repeat(64), shown: "notices@example.test" },
      ],
    };
    expect(alarmMailParams(facts)).toEqual({
      AlertEmail: { stack: "hub", name: "AlertEmail", value_sha256: "a".repeat(64), shown: "alerts@example.test" },
      NoticeEmail: { stack: "hub", name: "NoticeEmail", value_sha256: "b".repeat(64), shown: "notices@example.test" },
    });
    expect(alarmMailParams({ params: [] })).toEqual({ AlertEmail: null, NoticeEmail: null });
  });

  it("a genesis body with a notify block does not read", () => {
    expect(readGenesis(canon({ kind: "genesis", notify: { targets: [] } })).ok).toBe(false);
  });
});
