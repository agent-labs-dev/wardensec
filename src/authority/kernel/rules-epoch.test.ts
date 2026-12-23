import { describe, expect, it } from "vitest";
import {
  DAY,
  hex,
  type Key,
  keeperId,
  Ledger,
  newKey,
  ORIGIN,
  type Placed,
  RP_ID,
} from "../../testing/authority-ledger.js";
import { FOLD_REFUSALS, type FoldState, fold } from "./fold.js";
import { readAdoptBody } from "./kinds/release-adopt.js";
import type { Json } from "./strictjson.js";
import { droppedFoldRules, foldRulesKnown, ownTrust, readFoldRules, readReleaseAdopt, trustHashes } from "./trust.js";

// Declared fold rules: a rule the adopted release declares judges every record from the point it takes effect,
// under every kernel that folds the ledger after; records before that point keep the verdict they had. An
// adoption that drops a rule, or names one this kernel does not know, is refused.

const K1 = keeperId(1);
const HASHES = trustHashes(ownTrust([])) as Record<string, Json>;
const GENESIS_KERNEL = { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) };
const LATER_KERNEL = { release_sha256: "f".repeat(64), kernel_sha256: "e".repeat(64) };

const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
const reasonOf = (s: FoldState, p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;
const fingerprint = (k: Key): string => hex(Buffer.from(k.spki, "base64url"));
const liveOf = (s: FoldState) =>
  s.roster.keepers
    .flatMap((k) => k.credentials)
    .filter((c) => c.state === "live")
    .map((c) => c.credential_id);
const classOf = (s: FoldState, k: Key) =>
  s.roster.keepers.flatMap((x) => x.credentials).find((c) => c.credential_id === k.credential_id)?.key_class;

function runAs(
  L: Ledger,
  release: { release_sha256: string; kernel_sha256: string } | undefined,
  now = L.now(),
): FoldState {
  const s = fold(L.input({ trust: { models: [], ...(release === undefined ? {} : { release }) } }), now);
  for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
  return s;
}

/** Genesis on the ledger's usual release, declaring `fold_rules` (absent when undefined, as before the field). */
function found(L: Ledger, keys: readonly Key[], foldRules?: readonly string[]): void {
  L.genesis(keys, undefined, {
    install: {
      signing_rp_id: RP_ID,
      signing_origin: ORIGIN,
      console_origin: "https://console.wd.example.test",
      authority_bucket: L.bucket,
      release: {
        version: "1.0.0",
        release_sha256: GENESIS_KERNEL.release_sha256,
        kernel_sha256: GENESIS_KERNEL.kernel_sha256,
        seq: 1,
        ...(foldRules === undefined ? {} : { fold_rules: [...foldRules] }),
      },
      params: [],
      accepted_gaps: [],
    },
  });
}

/** An authority-form adoption declaring `foldRules` (the field absent when undefined). */
function adopt(L: Ledger, by: Key, seq: number, foldRules?: readonly string[], refused = false): Placed {
  const c = String(seq + 2);
  return L.put(
    "release.adopt",
    K1,
    {
      version: `1.0.${seq}`,
      release_sha256: c.repeat(64),
      kernel_sha256: c.repeat(64),
      trust: HASHES,
      ...(foldRules === undefined ? {} : { fold_rules: [...foldRules] }),
    },
    { key: by, refused },
  );
}

const revoke = (L: Ledger, of: Key, by: Key, refused = false): Placed =>
  L.put(
    "credential.revoke",
    K1,
    { credential_id: of.credential_id, spki_sha256: fingerprint(of), reason: "Stolen." },
    { key: by, link: "anchor", refused },
  );

describe("declared fold rules in the fold", () => {
  it("judges one ledger the same under three running kernels, by each record's own position", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const a2 = newKey(K1);
    const a3 = newKey(K1);
    const a4 = newKey(K1);
    found(L, [a]);
    // Before any declaration: an unattested key enrols at the class history gave it.
    const add2 = L.enrolling("credential.add", K1, {}, [a2], { key: a });
    L.wait(4 * DAY);
    const ad1 = adopt(L, a, 1, ["last_credential"]);
    L.wait(4 * DAY);
    // The cap is not declared yet: this enrolment is still uncapped.
    const add3 = L.enrolling("credential.add", K1, {}, [a3], { key: a });
    L.wait(4 * DAY);
    const rvA = revoke(L, a, a2);
    L.wait(4 * DAY);
    const rv2 = revoke(L, a2, a3);
    L.wait(4 * DAY);
    const rv3 = revoke(L, a3, a3, true);
    const ad2 = adopt(L, a3, 2, ["cap_unattested", "last_credential"]);
    L.wait(4 * DAY);
    const add4 = L.enrolling("credential.add", K1, {}, [a4], { key: a3 });
    const now = L.now(10 * DAY);

    const verdicts = [GENESIS_KERNEL, LATER_KERNEL, undefined].map((release) => {
      const s = runAs(L, release, now);
      return {
        adoptedRules: s.trust.adopted?.fold_rules,
        add2: decisionOf(s, add2)?.status,
        class2: classOf(s, a2),
        ad1: decisionOf(s, ad1)?.status,
        add3: decisionOf(s, add3)?.status,
        class3: classOf(s, a3),
        rvA: decisionOf(s, rvA)?.status,
        rv2: decisionOf(s, rv2)?.status,
        rv3: reasonOf(s, rv3),
        ad2: decisionOf(s, ad2)?.status,
        add4: decisionOf(s, add4)?.status,
        class4: classOf(s, a4),
        live: liveOf(s),
        decisions: s.decisions.map((d) => [d.body_sha256, d.status, d.failed ?? null]),
        refused: s.refused.map((r) => [r.body_sha256, r.reason]),
      };
    });
    expect(verdicts[0]).toMatchObject({
      adoptedRules: ["cap_unattested", "last_credential"],
      add2: "applied",
      class2: "device_bound",
      ad1: "applied",
      add3: "applied",
      class3: "device_bound",
      rvA: "applied",
      rv2: "applied",
      rv3: "last_credential",
      ad2: "applied",
      add4: "applied",
      class4: "synced",
      live: [a3.credential_id, a4.credential_id],
    });
    expect(verdicts[1]).toEqual(verdicts[0]);
    expect(verdicts[2]).toEqual(verdicts[0]);
  });

  it("folds a ledger that declares nothing exactly as before the rules existed", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const spare = newKey(K1);
    found(L, [a, spare]);
    const first = revoke(L, a, spare);
    L.wait(4 * DAY);
    const last = revoke(L, spare, spare);
    const s = runAs(L, LATER_KERNEL, L.now(10 * DAY));
    expect(decisionOf(s, first)?.status).toBe("applied");
    expect(decisionOf(s, last)?.status).toBe("applied");
    expect(liveOf(s)).toEqual([]);
    expect(classOf(s, a)).toBe("device_bound");
    expect(s.trust.adopted?.fold_rules).toEqual([]);
  });

  it("applies both rules from the first record of an install founded declaring them", () => {
    const L = new Ledger();
    const a = newKey(K1);
    found(L, [a], ["cap_unattested", "last_credential"]);
    const rv = revoke(L, a, a, true);
    const s = runAs(L, LATER_KERNEL, L.now(10 * DAY));
    expect(classOf(s, a)).toBe("synced");
    expect(reasonOf(s, rv)).toBe("last_credential");
    expect(liveOf(s)).toEqual([a.credential_id]);
    expect(s.trust.adopted?.fold_rules).toEqual(["cap_unattested", "last_credential"]);
  });

  it("refuses an adoption that drops a rule, declares none over rules, or names an unknown rule", () => {
    const L = new Ledger();
    const a = newKey(K1);
    found(L, [a], ["cap_unattested", "last_credential"]);
    const drop = adopt(L, a, 1, ["last_credential"], true);
    const none = adopt(L, a, 2, undefined, true);
    const unknown = adopt(L, a, 3, ["cap_unattested", "future_rule", "last_credential"], true);
    const keep = adopt(L, a, 4, ["cap_unattested", "last_credential"]);
    L.wait(4 * DAY);
    const s = runAs(L, GENESIS_KERNEL, L.now(10 * DAY));
    expect(reasonOf(s, drop)).toBe("rules_dropped");
    expect(reasonOf(s, none)).toBe("rules_dropped");
    expect(reasonOf(s, unknown)).toBe("rules_unknown");
    expect(decisionOf(s, keep)?.status).toBe("applied");
    expect(s.trust.adopted?.fold_rules).toEqual(["cap_unattested", "last_credential"]);
  });

  it("refuses the second of two adoptions in flight when the first turned a rule on", () => {
    const L = new Ledger();
    const a = newKey(K1);
    found(L, [a]);
    const first = adopt(L, a, 1, ["cap_unattested", "last_credential"]);
    L.wait(DAY);
    const second = adopt(L, a, 2, ["last_credential"]);
    L.wait(5 * DAY);
    const s = runAs(L, GENESIS_KERNEL, L.now(10 * DAY));
    expect(decisionOf(s, first)?.status).toBe("applied");
    expect(decisionOf(s, second)).toMatchObject({ status: "failed", failed: "rules_dropped" });
    expect(s.trust.adopted?.fold_rules).toEqual(["cap_unattested", "last_credential"]);
  });

  it("cannot found an install whose genesis declares a rule this kernel does not know", () => {
    const L = new Ledger();
    const a = newKey(K1);
    found(L, [a], ["future_rule"]);
    const s = runAs(L, GENESIS_KERNEL);
    expect(s.genesis).toBeNull();
    expect(s.degraded_cause).toBe("rules_unknown");
  });

  it("judges a waiting record by the rules at its own position, not the head's", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const late = newKey(K1);
    found(L, [a]);
    // The adoption declares the cap and waits the widening row's day; the enrolment is classified 23 hours in,
    // while the adopted release still declares nothing, and matures later, after the adoption took effect.
    const ad = adopt(L, a, 1, ["cap_unattested", "last_credential"]);
    L.wait(23 * 3_600_000);
    const add = L.enrolling("credential.add", K1, {}, [late], { key: a });
    const s = runAs(L, GENESIS_KERNEL, L.now(10 * DAY));
    expect(decisionOf(s, ad)?.status).toBe("applied");
    expect(decisionOf(s, add)?.status).toBe("applied");
    expect(classOf(s, late)).toBe("device_bound");
  });

  it("turns the rules on after an old-shape upgrade, by one restraining adoption of the adopted release", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const spare = newKey(K1);
    found(L, [a, spare]);
    // The upgrade an older kernel folds: the new release adopted in the old shape, declaring nothing.
    const upgrade = adopt(L, a, 1);
    L.wait(4 * DAY);
    const rvA = revoke(L, a, spare);
    L.wait(4 * DAY);
    // The turn-on record: the adopted release again, only the rules added, floating as a restraining record does.
    const turnOn = L.put(
      "release.adopt",
      K1,
      {
        version: "1.0.1",
        release_sha256: "3".repeat(64),
        kernel_sha256: "3".repeat(64),
        trust: HASHES,
        fold_rules: ["cap_unattested", "last_credential"],
      },
      { key: spare, link: "anchor" },
    );
    const rvLast = revoke(L, spare, spare, true);
    const now = L.now(10 * DAY);
    const verdicts = [GENESIS_KERNEL, LATER_KERNEL, undefined].map((release) => {
      const s = runAs(L, release, now);
      return {
        upgrade: decisionOf(s, upgrade)?.status,
        upgradeCls: decisionOf(s, upgrade)?.cls,
        rvA: decisionOf(s, rvA)?.status,
        turnOn: decisionOf(s, turnOn)?.status,
        turnOnCls: decisionOf(s, turnOn)?.cls,
        turnOnLock: decisionOf(s, turnOn)?.lock_s,
        turnOnWidens: s.install_records.adopt_widens[turnOn.body_sha256] ?? null,
        rvLast: reasonOf(s, rvLast),
        adopted: s.trust.adopted?.release_sha256,
        kernel: s.trust.adopted?.kernel_sha256,
        rules: s.trust.adopted?.fold_rules,
        live: liveOf(s),
        decisions: s.decisions.map((d) => [d.body_sha256, d.status, d.cls, d.failed ?? null]),
        refused: s.refused.map((r) => [r.body_sha256, r.reason]),
      };
    });
    expect(verdicts[0]).toMatchObject({
      upgrade: "applied",
      upgradeCls: "root",
      rvA: "applied",
      turnOn: "applied",
      turnOnCls: "restraint",
      turnOnLock: 0,
      turnOnWidens: null,
      rvLast: "last_credential",
      adopted: "3".repeat(64),
      kernel: "3".repeat(64),
      rules: ["cap_unattested", "last_credential"],
      live: [spare.credential_id],
    });
    expect(verdicts[1]).toEqual(verdicts[0]);
    expect(verdicts[2]).toEqual(verdicts[0]);
  });

  it("reaches the short path from an alpha.4-shaped genesis upgraded in the old shape", () => {
    const L = new Ledger();
    const a = newKey(K1);
    // The fixture ledger's genesis, in the exact shape alpha.4's reader accepts (its genesis.ts reads
    // install.release as exactly version, release_sha256, kernel_sha256, seq): no fold_rules anywhere.
    const genesis = L.genesis([a]);
    const releaseFacts = (genesis.body.install as Record<string, Json>).release as Record<string, Json>;
    expect(Object.keys(releaseFacts).sort()).toEqual(["kernel_sha256", "release_sha256", "seq", "version"]);
    // The old-shape upgrade adoption, with the guarded code named as an alpha.4 console drafts it from the manifest.
    const guards = { verifier: "3".repeat(64), fence_writer: "4".repeat(64), enclave: "5".repeat(64) };
    L.put(
      "release.adopt",
      K1,
      { version: "1.0.1", release_sha256: "3".repeat(64), kernel_sha256: "3".repeat(64), trust: HASHES, guards },
      { key: a },
    );
    L.wait(4 * DAY);
    const before = runAs(L, GENESIS_KERNEL);
    // Reachable because both hold: the adopted release's trust is the upgrade body's own hashes, never null,
    // and its guards are the ones that body named, which the turn-on names again unchanged.
    expect(before.trust.adopted?.trust).toEqual(HASHES);
    expect(before.trust.adopted?.guards).toEqual(guards);
    const turnOn = L.put(
      "release.adopt",
      K1,
      {
        version: "1.0.1",
        release_sha256: "3".repeat(64),
        kernel_sha256: "3".repeat(64),
        trust: HASHES,
        guards,
        fold_rules: ["cap_unattested", "last_credential"],
      },
      { key: a, link: "anchor" },
    );
    const s = runAs(L, GENESIS_KERNEL, L.now(10 * DAY));
    expect(decisionOf(s, turnOn)).toMatchObject({ cls: "restraint", lock_s: 0, status: "applied" });
    expect(s.trust.adopted?.fold_rules).toEqual(["cap_unattested", "last_credential"]);
  });

  it("gives the restraining lock only to an adoption whose sole change is added rules", () => {
    const cases: [string, Record<string, Json>][] = [
      ["another kernel", { kernel_sha256: "9".repeat(64) }],
      [
        "guarded code named",
        { guards: { verifier: "3".repeat(64), fence_writer: "4".repeat(64), enclave: "5".repeat(64) } },
      ],
      ["a deployment named", { deployment_intents_sha256: "7".repeat(64) }],
      ["no rule added", { fold_rules: [] }],
    ];
    for (const [label, over] of cases) {
      const L = new Ledger();
      const a = newKey(K1);
      found(L, [a]);
      adopt(L, a, 1);
      L.wait(4 * DAY);
      const p = L.put(
        "release.adopt",
        K1,
        {
          version: "1.0.1",
          release_sha256: "3".repeat(64),
          kernel_sha256: "3".repeat(64),
          trust: HASHES,
          fold_rules: ["cap_unattested", "last_credential"],
          ...over,
        },
        { key: a, refused: true },
      );
      const s = runAs(L, GENESIS_KERNEL, L.now());
      const d = decisionOf(s, p);
      expect([label, d?.cls, d?.lock_s], label).toEqual([label, "root", 86_400]);
    }
  });

  it("keeps a freeze of the last live credential allowed where the rule is declared", () => {
    const L = new Ledger();
    const a = newKey(K1);
    found(L, [a], ["last_credential"]);
    const fz = L.put(
      "credential.freeze",
      K1,
      { credential_id: a.credential_id, reason: "stolen" },
      { key: a, link: "anchor" },
    );
    const s = runAs(L, GENESIS_KERNEL, L.now(10 * DAY));
    expect(reasonOf(s, fz)).toBeUndefined();
    expect(decisionOf(s, fz)?.status).toBe("applied");
  });
});

describe("reading a declared set", () => {
  it("reads sorted unique names and refuses every other shape", () => {
    expect(readFoldRules([])).toEqual([]);
    expect(readFoldRules(["cap_unattested", "last_credential"])).toEqual(["cap_unattested", "last_credential"]);
    for (const bad of [
      ["last_credential", "cap_unattested"],
      ["cap_unattested", "cap_unattested"],
      ["Cap_Unattested"],
      [""],
      ["a b"],
      [1],
      "cap_unattested",
      null,
      undefined,
    ] as const) {
      expect(readFoldRules(bad as Json)).toBeNull();
    }
    expect(foldRulesKnown(["cap_unattested"])).toBe(true);
    expect(foldRulesKnown(["future_rule"])).toBe(false);
    expect(droppedFoldRules(["a_x", "b_x"], ["b_x"])).toEqual(["a_x"]);
  });

  it("reads the field in an adoption body, and its absence as no declaration", () => {
    const base = {
      version: "1.0.1",
      release_sha256: "c".repeat(64),
      kernel_sha256: "c".repeat(64),
      trust: HASHES,
    } as Record<string, Json>;
    expect(readReleaseAdopt({ ...base })?.fold_rules).toEqual([]);
    expect(readReleaseAdopt({ ...base, fold_rules: ["last_credential"] })?.fold_rules).toEqual(["last_credential"]);
    expect(readReleaseAdopt({ ...base, fold_rules: ["zzz", "aaa"] })).toBeNull();
    expect(readReleaseAdopt({ ...base, fold_rules: [], other: 1 })).toBeNull();
    expect(readAdoptBody({ ...base, fold_rules: ["last_credential"] } as never)).toMatchObject({
      form: "authority",
      fold_rules: ["last_credential"],
    });
  });
});
