import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { DAY, iso, keeperId, Ledger, MIN, newKey, S } from "../../../testing/authority-ledger.js";
import { canon } from "../canon.js";
import neverQuietFile from "../data/never-quiet.json" with { type: "json" };
import { type FoldState, fold } from "../fold.js";
import {
  type ActiveChange,
  evaluateChange,
  NEVER_QUIET,
  POLICY_DEFAULTS,
  type PolicyContext,
  replayKey,
  valueSha256,
} from "../policykeys.js";
import type { Json } from "../strictjson.js";

//  The kernel rows `rules.custom` and `rules.vendor_pack`.
// - rules.custom maps CR-nnn to {version, status, severity, body_sha256, body, preview_sha256}: at most 100 entries,
//   a body of at most 8 KiB with lang wdc1 that hashes to body_sha256. Severity is read from the entry, never the body.
// - Classes, both ways: add in shadow loud; add live, shadow to live or a severity raised loud, except a high rule
//   turned on now, which the cost-and-load rule holds (access); live to shadow, remove, severity lowered or an edit
//   quiet. A raise and a narrowing in one change is two changes.
// - rules.vendor_pack = {serial, sha256}, classed by packDelta over the bodies the folder supplies by hash.
// - Neither row can name a never-quiet rule, a self code or rules.status, and the never-quiet list is untouched.

const sha = (s: string | Uint8Array) => createHash("sha256").update(s).digest("hex");

function body(id = "CR-001", over: Record<string, Json> = {}): string {
  return canon({
    lang: "wdc1",
    id,
    version: 1,
    title: "Public buckets",
    what: "Flags a bucket open to the internet.",
    severity: "medium",
    fields_sha256: "f".repeat(64),
    match: { over: "asset", kind: "s3.bucket", where: { field: "public", op: "eq", value: true } },
    tests: { matched: [], unmatched: [] },
    ...over,
  });
}

function entry(over: Record<string, Json> = {}, b = body()): Record<string, Json> {
  return {
    version: 1,
    status: "shadow",
    severity: "medium",
    body_sha256: sha(b),
    body: b,
    preview_sha256: "a".repeat(64),
    ...over,
  };
}

const KEY = "rules.custom";

function classOf(change: Record<string, unknown>, before: Json = POLICY_DEFAULTS[KEY] as Json, ctx?: PolicyContext) {
  const v = evaluateChange(change, before, ctx);
  return v.ok ? v.class : `refused:${v.reason}`;
}

const set = (value: Json, subject = "CR-001") => ({ key: KEY, op: "set", subject, value });
const unset = (subject = "CR-001") => ({ key: KEY, op: "unset", subject });
const holding = (e: Record<string, Json>, subject = "CR-001"): Json => ({ [subject]: e });

describe("rules.custom: every change classes both ways", () => {
  it("adds a rule in shadow loud, and removing it again quiet", () => {
    expect(classOf(set(entry()))).toBe("loud");
    expect(classOf(unset(), holding(entry()))).toBe("quiet");
  });

  it("adds a rule live loud, unless it is a high rule turned on now (the cost-and-load rule: access)", () => {
    expect(classOf(set(entry({ status: "live" })))).toBe("loud");
    expect(classOf(set(entry({ status: "live", severity: "low" })))).toBe("loud");
    expect(classOf(set(entry({ status: "live", severity: "high" })))).toBe("access");
    // A high rule added in shadow is only "would have fired": loud.
    expect(classOf(set(entry({ severity: "high" })))).toBe("loud");
    expect(classOf(unset(), holding(entry({ status: "live", severity: "high" })))).toBe("quiet");
  });

  it("shadow to live is loud (access for a high rule); live to shadow is quiet", () => {
    expect(classOf(set(entry({ status: "live" })), holding(entry()))).toBe("loud");
    expect(classOf(set(entry()), holding(entry({ status: "live" })))).toBe("quiet");
    const high = { severity: "high" };
    expect(classOf(set(entry({ ...high, status: "live" })), holding(entry(high)))).toBe("access");
    expect(classOf(set(entry(high)), holding(entry({ ...high, status: "live" })))).toBe("quiet");
  });

  it("a severity raised is loud (access when it makes a live rule high); lowered is quiet", () => {
    expect(classOf(set(entry({ severity: "high" })), holding(entry({ severity: "low" })))).toBe("loud");
    expect(classOf(set(entry({ severity: "low" })), holding(entry({ severity: "high" })))).toBe("quiet");
    const live = { status: "live" };
    expect(classOf(set(entry({ ...live, severity: "medium" })), holding(entry({ ...live, severity: "info" })))).toBe(
      "loud",
    );
    expect(classOf(set(entry({ ...live, severity: "high" })), holding(entry({ ...live, severity: "medium" })))).toBe(
      "access",
    );
    expect(classOf(set(entry({ ...live, severity: "medium" })), holding(entry({ ...live, severity: "high" })))).toBe(
      "quiet",
    );
  });

  it.each([
    ["low", "medium", "loud"],
    ["medium", "high", "access"],
  ] as const)("raises a live rule from %s to %s with the same conditions and preview", (from, severity, expected) => {
    const prior = holding(entry({ status: "live", severity: from }, body("CR-001", { severity: from })));
    const next = { status: "live", version: 2, severity };
    const raised = entry(next, body("CR-001", { version: 2, severity }));
    expect(classOf(set(raised), prior)).toBe(expected);
    expect(classOf(set({ ...raised, preview_sha256: "b".repeat(64) }), prior)).toBe("refused:split_change");
    const edits: Record<string, Json>[] = [
      { title: "Changed" },
      { match: { over: "event" } },
      { tests: { matched: [{}] } },
      { version: 3 },
      { severity: from },
    ];
    for (const delta of edits) {
      const edited = body("CR-001", { version: 2, severity, ...delta });
      expect(classOf(set(entry(next, edited)), prior)).toBe("refused:split_change");
    }
  });

  it("refuses to promote a changed predicate", () => {
    const edited = body("CR-001", { version: 2, match: { over: "asset", kind: "iam.role" } });
    expect(classOf(set(entry({ status: "live", version: 2 }, edited)), holding(entry()))).toBe("refused:split_change");
  });

  it("an edit of the body is quiet either way, as is a new version or preview alone", () => {
    const wider = body("CR-001", { version: 2, match: { over: "asset", kind: "s3.bucket", where: { any: [] } } });
    expect(classOf(set(entry({ version: 2 }, wider)), holding(entry()))).toBe("quiet");
    expect(classOf(set(entry()), holding(entry({ version: 2 }, wider)))).toBe("quiet");
    expect(classOf(set(entry({ version: 2 })), holding(entry()))).toBe("quiet");
    expect(classOf(set(entry({ preview_sha256: "b".repeat(64) })), holding(entry()))).toBe("quiet");
  });

  it("refuses a raise and a narrowing in one change: each direction is signed on its own", () => {
    expect(classOf(set(entry({ status: "live", severity: "low" })), holding(entry({ severity: "high" })))).toBe(
      "refused:split_change",
    );
    const edited = body("CR-001", { version: 2 });
    expect(classOf(set(entry({ status: "live", version: 2 }, edited)), holding(entry()))).toBe("refused:split_change");
  });

  it("reads severity from the entry, never from the body", () => {
    // The body claims info; the entry says high and live. The kernel classes by the entry; the scanner refuses the
    // mismatch (CUSTOM_RULE_INVALID).
    const b = body("CR-001", { severity: "info" });
    expect(classOf(set(entry({ status: "live", severity: "high" }, b)))).toBe("access");
    const quiet = body("CR-001", { severity: "high" });
    expect(classOf(set(entry({ status: "live", severity: "low" }, quiet)))).toBe("loud");
  });
});

describe("rules.custom: the shape the kernel checks", () => {
  it("holds a body of at most 8 KiB with lang wdc1 that hashes to body_sha256", () => {
    expect(classOf(set(entry({ body_sha256: "0".repeat(64) })))).toBe("refused:bad_value");
    const wdp = body("CR-001", { lang: "wdp1" });
    expect(classOf(set(entry({}, wdp)))).toBe("refused:bad_value");
    const big = body("CR-001", { what: "x".repeat(8200) });
    expect(classOf(set(entry({}, big)))).toBe("refused:bad_value");
    const notJson = "{lang: wdc1}";
    expect(classOf(set(entry({ body_sha256: sha(notJson), body: notJson })))).toBe("refused:bad_value");
    const ctl = `${body().slice(0, -1)},"x":"\u0007"}`;
    expect(classOf(set(entry({ body_sha256: sha(ctl), body: ctl })))).toBe("refused:bad_value");
    // Exactly at the limit is admitted.
    const pad = 8192 - body("CR-001", { what: "" }).length;
    const edge = body("CR-001", { what: "y".repeat(pad) });
    expect(edge.length).toBe(8192);
    expect(classOf(set(entry({}, edge)))).toBe("loud");
  });

  it("refuses a critical severity, an unknown status, and fields outside the entry", () => {
    expect(classOf(set(entry({ severity: "critical" })))).toBe("refused:bad_value");
    expect(classOf(set(entry({ status: "off" })))).toBe("refused:bad_value");
    expect(classOf(set({ ...entry(), title: "x" }))).toBe("refused:bad_value");
    const { preview_sha256: _p, ...noPreview } = entry();
    expect(classOf(set(noPreview))).toBe("refused:bad_value");
  });

  it("holds at most 100 rules", () => {
    const many: Record<string, Json> = {};
    for (let i = 0; i < 100; i += 1) many[`CR-${String(i).padStart(3, "0")}`] = entry();
    expect(classOf(set(entry(), "CR-100"), many)).toBe("refused:too_many");
    expect(classOf(unset("CR-000"), many)).toBe("quiet");
  });

  it("never names a never-quiet rule, a self code or rules.status", () => {
    for (const subject of [
      ...NEVER_QUIET.rules,
      NEVER_QUIET.self_codes[0] as string,
      "rules.status",
      "P-001",
      "CR-1",
    ]) {
      expect(classOf(set(entry(), subject))).toBe("refused:bad_subject");
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------
// rules.vendor_pack

function packBytes(serial: number, rules: readonly Record<string, Json>[]): Uint8Array {
  return new TextEncoder().encode(
    canon({
      v: 1,
      ctx: "wardensec.rulepack.v1",
      serial,
      issued: "2026-10-01T00:00:00Z",
      min_release: "1.0.0",
      fields_sha256: "f".repeat(64),
      rules,
      changes: [],
    }),
  );
}

const prule = (n: number, severity = "medium"): Record<string, Json> => ({
  id: `P-${String(n).padStart(3, "0")}`,
  severity,
  match: { over: "asset", kind: "iam.role", where: { field: "admin", op: "eq", value: true } },
});

const P1 = packBytes(1, [prule(1)]);
const P2 = packBytes(2, [prule(1), prule(2)]);
const P3 = packBytes(3, [prule(2)]);
const ref = (serial: number, b: Uint8Array) => ({ serial, sha256: sha(b) });
const supply = (...packs: Uint8Array[]): PolicyContext => {
  const by = new Map(packs.map((b) => [sha(b), b]));
  return { bodies: (h) => by.get(h) ?? null };
};
const adopt = (value: Json) => ({ key: "rules.vendor_pack", op: "set", value });

describe("rules.vendor_pack: classed by the two bodies the folder supplies by hash", () => {
  it("adopting a pack that only adds is loud; one that retires is quiet; the reverse of each too", () => {
    const ctx = supply(P1, P2, P3);
    expect(classOf(adopt(ref(1, P1)), null, ctx)).toBe("loud");
    expect(classOf(adopt(ref(2, P2)), ref(1, P1), ctx)).toBe("loud");
    expect(classOf(adopt(ref(1, P1)), ref(2, P2), ctx)).toBe("quiet");
    expect(classOf(adopt(ref(3, P3)), ref(2, P2), ctx)).toBe("quiet");
    expect(classOf(adopt(ref(2, P2)), ref(3, P3), ctx)).toBe("quiet");
    expect(classOf(adopt(null), ref(1, P1), ctx)).toBe("quiet");
  });

  it("refuses a change whose bodies the folder did not supply, or whose bytes do not match", () => {
    expect(classOf(adopt(ref(1, P1)), null)).toBe("refused:pack_unknown");
    expect(classOf(adopt(ref(2, P2)), ref(1, P1), supply(P2))).toBe("refused:pack_unknown");
    const liar: PolicyContext = { bodies: () => P2 };
    expect(classOf(adopt(ref(1, P1)), null, liar)).toBe("refused:pack_unknown");
    // A serial other than the pack's own.
    expect(classOf(adopt({ serial: 9, sha256: sha(P1) }), null, supply(P1))).toBe("refused:pack_unknown");
  });

  it("replays a pack change only over the value it was admitted against", () => {
    const at = 1_800_000_000_000;
    const loud: ActiveChange = {
      change: { key: "rules.vendor_pack", op: "set", value: ref(1, P1) },
      class: "loud",
      before_sha256: valueSha256(null),
    };
    const next: ActiveChange = {
      change: { key: "rules.vendor_pack", op: "set", value: ref(2, P2) },
      class: "loud",
      before_sha256: valueSha256(ref(1, P1)),
    };
    expect(replayKey("rules.vendor_pack", [loud, next], at as never).value).toEqual(ref(2, P2));
    // Without the first, the second was admitted over another value: moot, never re-classed without the bodies.
    expect(replayKey("rules.vendor_pack", [next], at as never)).toMatchObject({ value: null, moot: 1 });
    // A change with no admitted hash is moot.
    const { before_sha256: _b, ...bare } = loud;
    expect(replayKey("rules.vendor_pack", [bare], at as never)).toMatchObject({ value: null, moot: 1 });
  });

  it("is a value of {serial, sha256} or null and nothing else", () => {
    expect(POLICY_DEFAULTS["rules.vendor_pack"]).toBeNull();
    expect(POLICY_DEFAULTS[KEY]).toEqual({});
    expect(classOf(adopt({ serial: 0, sha256: sha(P1) }), null, supply(P1))).toBe("refused:bad_value");
    expect(classOf(adopt({ serial: 1, sha256: sha(P1), rules: [] }), null, supply(P1))).toBe("refused:bad_value");
    expect(classOf(adopt("V-002"), null, supply(P1))).toBe("refused:bad_value");
  });
});

// V-048's age limits. A smaller limit raises more findings, so lowering is loud, raising quiet.
describe("vulns.ami_max_age_days and vulns.image_max_age_days", () => {
  for (const key of ["vulns.ami_max_age_days", "vulns.image_max_age_days"]) {
    it(`${key}: defaults to 180 days, lowering is loud and raising quiet`, () => {
      expect(POLICY_DEFAULTS[key]).toBe(180);
      expect(classOf({ key, op: "set", value: 90 }, 180)).toBe("loud");
      expect(classOf({ key, op: "set", value: 365 }, 180)).toBe("quiet");
      expect(classOf({ key, op: "set", value: 180 }, 180)).toBe("refused:no_change");
    });

    it(`${key}: holds a whole number of days from 30 to 3650`, () => {
      for (const value of [29, 3651, 90.5, "90", null, true]) {
        expect(classOf({ key, op: "set", value: value as Json }, 180), String(value)).toBe("refused:bad_value");
      }
      for (const value of [30, 3650]) expect(classOf({ key, op: "set", value }, 180)).not.toMatch(/^refused/);
    });
  }

  it("are not never-quiet: neither names a rule", () => {
    expect(neverQuietFile.rules).not.toContain("V-048");
    expect(neverQuietFile.rules).not.toContain("V-049");
  });
});

describe("the never-quiet list is untouched", () => {
  it("still holds the same rules and self codes, and rules.status still refuses to quiet them", () => {
    expect(NEVER_QUIET.rules).toEqual(neverQuietFile.rules);
    expect(NEVER_QUIET.self_codes).toEqual(neverQuietFile.self_codes);
    expect(neverQuietFile.rules).toEqual(["V-002", "V-016", "V-024", "V-025"]);
    for (const r of NEVER_QUIET.rules) {
      expect(classOf({ key: "rules.status", op: "set", subject: r, value: "shadow" }, {})).toBe(
        "refused:never_quiet_rule",
      );
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Through the fold: the folder supplies the pack bodies by hash in `trust.manifests`.

describe("the fold judges a pack adoption by the bodies it supplies", () => {
  const K1 = keeperId(1);
  const loudEffect = (before: Json, after: Json) => ({
    class: "loud",
    before_sha256: valueSha256(before),
    after_sha256: valueSha256(after),
  });

  function adoptIn(manifests?: ReadonlyMap<string, Uint8Array>): { s: FoldState; hash: string } {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const p = L.put(
      "policy.change",
      K1,
      { change: adopt(ref(1, P1)), effect: loudEffect(null, ref(1, P1)), reason: "New rules." },
      { key: a, ...(manifests === undefined ? { refused: true } : {}) },
    );
    const s = fold(L.input(manifests === undefined ? {} : { trust: { ...L.input().trust, manifests } }), L.now());
    return { s, hash: p.body_sha256 };
  }

  it("applies an adoption whose pack it holds, unlicensed, and records the hash it was admitted against", () => {
    const { s, hash } = adoptIn(new Map([[sha(P1), P1]]));
    expect(s.license.state).toBe("unlicensed");
    expect(s.refused.find((r) => r.body_sha256 === hash)).toBeUndefined();
    expect(s.policy["rules.vendor_pack"]).toEqual(ref(1, P1));
    expect(s.policy_changes["rules.vendor_pack"]?.[0]?.before_sha256).toBe(valueSha256(null));
  });

  it("refuses one whose pack it was not given", () => {
    const { s, hash } = adoptIn();
    expect(s.refused.find((r) => r.body_sha256 === hash)?.reason).toBe("pack_unknown");
    expect(s.policy["rules.vendor_pack"] ?? null).toBeNull();
  });

  it("re-judges a quiet pack change by the bodies too, and a quiet one waits its lock", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    L.put(
      "policy.change",
      K1,
      { change: adopt(ref(2, P2)), effect: loudEffect(null, ref(2, P2)), reason: "Rules." },
      { key: a },
    );
    const lm = L.t + MIN;
    const created = Math.floor((lm - 10 * S) / S) * S;
    L.put(
      "policy.change",
      K1,
      {
        change: adopt(ref(3, P3)),
        effect: {
          class: "quiet",
          before_sha256: valueSha256(ref(2, P2)),
          after_sha256: valueSha256(ref(3, P3)),
          basis: { run_id: "run-2026-10-03", report_hash: "e".repeat(64) },
        },
        reason: "Retire P-001.",
        expires: iso(created + 30 * DAY),
      },
      { key: a, lm, created },
    );
    L.wait(DAY);
    const manifests = new Map([P2, P3].map((b) => [sha(b), b]));
    const s = fold(L.input({ trust: { ...L.input().trust, manifests } }), L.now());
    expect(s.refused.map((r) => r.reason)).toEqual([]);
    expect(s.policy["rules.vendor_pack"]).toEqual(ref(3, P3));
  });
});
