import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { MAX_EMBERS_PER_RECORD } from "../authority/kernel/kinds/ember-drill.js";
import { EMBER_LABELS, MAX_EMBERS as KERNEL_MAX_EMBERS } from "../authority/kernel/policykeys/assets.js";
import { evaluateChange, POLICY_KEY_TABLE, rowAdmits } from "../authority/kernel/policykeys.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { EMBER_KINDS, EMBER_TYPE_LABELS, type EmberRegistry, MAX_EMBERS, PolicyFile } from "../model/config.js";
import {
  EMBER_SET_MISMATCH,
  EMBERS_SECRET_KEY,
  EMBERS_SECRET_NAME,
  emberHash,
  type LiveCheck,
  parseEmberSecret,
  proposeRegistration,
  reconcileEmbers,
  secretsManagerPath,
} from "./registry.js";

// Intelligence design 3.21 "Registry",. The scanner hashes the Secret's identifiers with a salt inside the signed body,
// shows the keeper a count and the types, refuses anything not live, and on each run watches the union of the signed
// set and the Secret's set. Raw identifiers never leave this module.

const SALT = "ab".repeat(32);
const KEY = "AKIAIOSFODNN7EXAMPLE";
const ROLE = "arn:aws:iam::123456789012:role/svc-billing-replica";
const PARAM = "arn:aws:ssm:us-east-1:123456789012:parameter/prod/db/password";
const SECRET = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/stripe-AbCdEf";
const KMS = "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab";

const secretText = (embers: { kind: string; id: string }[]): string => JSON.stringify({ v: 1, embers });
const SET = [
  { kind: "access_key", id: KEY },
  { kind: "role", id: ROLE },
  { kind: "parameter", id: PARAM },
];
const allLive: LiveCheck = () => "live";
const fixedSalt = () => Buffer.from(SALT, "hex");
const IDS = [KEY, ROLE, PARAM, SECRET, KMS];
const leaksNoId = (v: unknown): void => {
  const s = JSON.stringify(v);
  for (const id of IDS) expect(s).not.toContain(id);
  expect(s).not.toContain("svc-billing");
};

function registered(set = SET): EmberRegistry {
  const p = proposeRegistration(parseEmberSecret(secretText(set)), allLive, fixedSalt);
  if (!p.ok) throw new Error(p.reason);
  return p.value;
}

describe("names and paths (C27)", () => {
  it("keeps identifiers in Secrets Manager wardensec/<InstallId>/embers and Secret wardensec-embers", () => {
    expect(secretsManagerPath("wd-0123456789abcdef")).toBe("wardensec/wd-0123456789abcdef/embers");
    expect(EMBERS_SECRET_NAME).toBe("wardensec-embers");
    expect(EMBERS_SECRET_KEY).toBe("embers.json");
  });

  it("refuses an install id that could leave the wardensec/ prefix", () => {
    for (const bad of ["", "../x", "a/b", "x\n", "A".repeat(65)]) expect(() => secretsManagerPath(bad)).toThrow();
  });
});

describe("the hash", () => {
  it("is sha256(salt ‖ kind ‖ NUL ‖ id), lower-case hex", () => {
    const want = createHash("sha256")
      .update(Buffer.concat([Buffer.from(SALT, "hex"), Buffer.from("role\0"), Buffer.from(ROLE)]))
      .digest("hex");
    expect(emberHash(SALT, "role", ROLE)).toBe(want);
  });

  it("depends on the salt, the kind and the id", () => {
    const h = emberHash(SALT, "role", ROLE);
    expect(emberHash("cd".repeat(32), "role", ROLE)).not.toBe(h);
    expect(emberHash(SALT, "secret", ROLE)).not.toBe(h);
    expect(emberHash(SALT, "role", `${ROLE}x`)).not.toBe(h);
  });

  it("refuses a salt that is not 32 bytes of lower-case hex", () => {
    expect(() => emberHash("ab", "role", ROLE)).toThrow();
    expect(() => emberHash("AB".repeat(32), "role", ROLE)).toThrow();
  });
});

describe("reading the Secret: attacker-shaped input never throws", () => {
  it("reads a well-formed set", () => {
    expect(parseEmberSecret(secretText(SET))).toEqual(SET);
  });

  it("reads every kind", () => {
    const all = [
      { kind: "access_key", id: KEY },
      { kind: "role", id: ROLE },
      { kind: "parameter", id: PARAM },
      { kind: "secret", id: SECRET },
      { kind: "kms_key", id: KMS },
    ];
    expect(parseEmberSecret(secretText(all))).toEqual(all);
    expect(all.map((e) => e.kind).sort()).toEqual([...EMBER_KINDS].sort());
  });

  it("returns null for anything else", () => {
    const bad: unknown[] = [
      undefined,
      null,
      42,
      "",
      "{",
      "[]",
      JSON.stringify({ v: 2, embers: SET }),
      JSON.stringify({ v: 1, embers: SET, extra: 1 }),
      JSON.stringify({ v: 1, embers: [] }),
      secretText([{ kind: "user", id: "x" }]),
      secretText([{ kind: "role", id: "" }]),
      secretText([{ kind: "role", id: `${ROLE}\n` }]),
      secretText([{ kind: "role", id: `${ROLE}​` }]),
      secretText([{ kind: "role", id: "r".repeat(2049) }]),
      secretText([{ kind: "access_key", id: "not-a-key" }]),
      secretText([{ kind: "role", id: "arn:aws:iam::123456789012:user/x" }]),
      secretText([{ kind: "parameter", id: ROLE }]),
      secretText([...SET, SET[0] as { kind: string; id: string }]),
      secretText(Array.from({ length: MAX_EMBERS + 1 }, (_, i) => ({ kind: "role", id: `${ROLE}${i}` }))),
      JSON.stringify({ v: 1, embers: [{ kind: "role", id: ROLE, note: "x" }] }),
      JSON.stringify({ __proto__: { v: 1 }, embers: SET }),
    ];
    for (const b of bad) expect(parseEmberSecret(b), String(b).slice(0, 80)).toBeNull();
  });
});

describe("registration: computed by the scanner, verified against live resources", () => {
  it("builds the signed body: a fresh 32-byte salt, one hash per ember, labels and the count", () => {
    const p = proposeRegistration(parseEmberSecret(secretText(SET)), allLive, fixedSalt);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.salt).toBe(SALT);
    expect(p.value.count).toBe(3);
    expect(p.value.embers).toEqual(
      SET.map((e) => ({
        kind: e.kind,
        h: emberHash(SALT, e.kind as never, e.id),
        type_label: EMBER_TYPE_LABELS[e.kind as keyof typeof EMBER_TYPE_LABELS],
      })),
    );
    expect(p.summary).toEqual({
      count: 3,
      types: [
        { type_label: "IAM access key", n: 1 },
        { type_label: "IAM role", n: 1 },
        { type_label: "SSM parameter", n: 1 },
      ],
    });
    leaksNoId(p);
  });

  it("produces a value both the kernel row and the loader admit", () => {
    const v = registered();
    expect(rowAdmits(POLICY_KEY_TABLE["assets.embers"] as never, v)).toBe(true);
    expect(PolicyFile.safeParse({ assets: { embers: v } }).success).toBe(true);
  });

  it("draws a fresh salt from the random source on each registration", () => {
    const a = proposeRegistration(parseEmberSecret(secretText(SET)), allLive);
    const b = proposeRegistration(parseEmberSecret(secretText(SET)), allLive);
    expect(a.ok && b.ok).toBe(true);
    if (a.ok && b.ok) {
      expect(a.value.salt).toMatch(/^[0-9a-f]{64}$/);
      expect(a.value.salt).not.toBe(b.value.salt);
    }
  });

  it("refuses when any ember is not live, naming counts and types only", () => {
    const live: LiveCheck = (kind) => (kind === "role" ? "absent" : "live");
    const p = proposeRegistration(parseEmberSecret(secretText(SET)), live, fixedSalt);
    expect(p).toEqual({ ok: false, reason: "not_live", types: [{ type_label: "IAM role", n: 1 }] });
    leaksNoId(p);
  });

  it("refuses when liveness cannot be proven from the snapshot (no phantom registers)", () => {
    const live: LiveCheck = (kind) => (kind === "parameter" ? "unknown" : "live");
    const p = proposeRegistration(parseEmberSecret(secretText(SET)), live, fixedSalt);
    expect(p).toEqual({ ok: false, reason: "unverifiable", types: [{ type_label: "SSM parameter", n: 1 }] });
  });

  it("refuses an unreadable Secret", () => {
    expect(proposeRegistration(null, allLive, fixedSalt)).toEqual({ ok: false, reason: "secret_unreadable" });
  });

  it("treats a throwing live check as unverifiable, never as live", () => {
    const live: LiveCheck = () => {
      throw new Error("boom");
    };
    const p = proposeRegistration(parseEmberSecret(secretText(SET)), live, fixedSalt);
    expect(p.ok).toBe(false);
    if (!p.ok) expect(p.reason).toBe("unverifiable");
  });

  it("refuses a salt source that does not give 32 bytes", () => {
    const p = proposeRegistration(parseEmberSecret(secretText(SET)), allLive, () => Buffer.alloc(16));
    expect(p).toEqual({ ok: false, reason: "salt_unavailable" });
  });
});

describe("each run: the Secret against the signed set", () => {
  it("matches: no mismatch, the signed set is watched", () => {
    const signed = registered();
    const r = reconcileEmbers(signed, parseEmberSecret(secretText(SET)));
    expect(r).toEqual({
      state: "registered",
      mismatch: null,
      watch: signed.embers.map((e) => ({ kind: e.kind, h: e.h })),
    });
  });

  it("an injected extra is watched too and raises EMBER_SET_MISMATCH (high)", () => {
    const signed = registered();
    const r = reconcileEmbers(signed, parseEmberSecret(secretText([...SET, { kind: "secret", id: SECRET }])));
    expect(r.mismatch).toEqual({ code: EMBER_SET_MISMATCH, severity: "high", extra: 1, missing: 0 });
    expect(r.watch).toHaveLength(4);
    expect(r.watch).toContainEqual({ kind: "secret", h: emberHash(SALT, "secret", SECRET) });
    leaksNoId(r);
  });

  it("a removed one stays watched from the signed set", () => {
    const signed = registered();
    const r = reconcileEmbers(signed, parseEmberSecret(secretText(SET.slice(1))));
    expect(r.mismatch).toEqual({ code: EMBER_SET_MISMATCH, severity: "high", extra: 0, missing: 1 });
    expect(r.watch).toEqual(signed.embers.map((e) => ({ kind: e.kind, h: e.h })));
  });

  it("an unreadable or deleted Secret is a mismatch and the signed set stays watched", () => {
    const signed = registered();
    const r = reconcileEmbers(signed, null);
    expect(r.mismatch).toEqual({ code: EMBER_SET_MISMATCH, severity: "high", extra: 0, missing: 3 });
    expect(r.watch).toHaveLength(3);
  });

  it("a kind swap is both an extra and a missing one", () => {
    const signed = registered([{ kind: "role", id: ROLE }]);
    const r = reconcileEmbers(signed, parseEmberSecret(secretText([{ kind: "parameter", id: PARAM }])));
    expect(r.mismatch).toMatchObject({ extra: 1, missing: 1 });
    expect(r.watch).toHaveLength(2);
  });

  it("with nothing registered, nothing is watched and nothing is raised", () => {
    expect(reconcileEmbers(null, parseEmberSecret(secretText(SET)))).toEqual({
      state: "unregistered",
      mismatch: null,
      watch: [],
    });
  });

  it("the watched set is frozen", () => {
    const r = reconcileEmbers(registered(), null);
    expect(Object.isFrozen(r.watch)).toBe(true);
    expect(Object.isFrozen(r.watch[0])).toBe(true);
  });
});

describe("the signed key assets.embers (3.24): register loud, retire quiet", () => {
  const classOf = (value: Json, before: Json): string => {
    const v = evaluateChange({ key: "assets.embers", op: "set", value }, before);
    return v.ok ? v.class : `refused:${v.reason}`;
  };
  const reg = registered() as unknown as Json;
  const fewer = registered(SET.slice(0, 2)) as unknown as Json;

  it("holds one value, nothing by default, and caps like a drill record", () => {
    expect(POLICY_KEY_TABLE["assets.embers"]?.shape).toBe("value");
    expect(POLICY_KEY_TABLE["assets.embers"]?.ceiling).toBe(true);
    expect(PolicyFile.parse({}).assets.embers).toBeNull();
    expect(MAX_EMBERS).toBe(MAX_EMBERS_PER_RECORD);
    expect(KERNEL_MAX_EMBERS).toBe(MAX_EMBERS);
    expect(EMBER_LABELS).toEqual(EMBER_TYPE_LABELS);
  });

  it("first registration is loud; retiring all is quiet", () => {
    expect(classOf(reg, null)).toBe("loud");
    expect(classOf(null, reg)).toBe("quiet");
  });

  it("adding embers under the same salt is loud; removing some is quiet; both at once is split", () => {
    expect(classOf(reg, fewer)).toBe("loud");
    expect(classOf(fewer, reg)).toBe("quiet");
    const swapped = registered([...SET.slice(0, 2), { kind: "secret", id: SECRET }]) as unknown as Json;
    expect(classOf(swapped, reg)).toBe("refused:split_change");
  });

  it("a new salt over a standing set is split: retire, then register", () => {
    const resalted = { ...(reg as object), salt: "cd".repeat(32) } as Json;
    expect(classOf(resalted, reg)).toBe("refused:split_change");
  });

  it("refuses a body whose count, labels or hashes do not hold, as the loader does", () => {
    const base = registered();
    const bad: unknown[] = [
      { ...base, count: base.count + 1 },
      { ...base, salt: "AB".repeat(32) },
      { ...base, embers: [], count: 0 },
      { ...base, embers: [{ ...base.embers[0], type_label: "IAM role" }, ...base.embers.slice(1)] },
      { ...base, embers: [...base.embers, base.embers[0]], count: base.count + 1 },
      { ...base, embers: [{ ...base.embers[0], h: "x" }, ...base.embers.slice(1)] },
      { ...base, embers: [{ ...base.embers[0], kind: "user" }, ...base.embers.slice(1)] },
      { ...base, extra: 1 },
      { salt: SALT, count: 0 },
    ];
    for (const b of bad) {
      expect(rowAdmits(POLICY_KEY_TABLE["assets.embers"] as never, b), JSON.stringify(b)).toBe(false);
      expect(PolicyFile.safeParse({ assets: { embers: b } }).success, JSON.stringify(b)).toBe(false);
    }
  });
});
