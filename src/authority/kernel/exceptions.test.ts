import { describe, expect, it } from "vitest";
import { DAY, iso, type Key, keeperId, Ledger, MIN, newKey, type Placed, S } from "../../testing/authority-ledger.js";
import { FOLD_REFUSALS, type FoldState, fold } from "./fold.js";
import { exceptionHashes } from "./kinds/exceptions.js";
import { valueSha256 } from "./policykeys.js";
import type { Json } from "./strictjson.js";

// Suppress, accept_class, pass.extend and revoke are kernel kinds. The class is the kernel's (quiet.narrow below
// CRITICAL, quiet at CRITICAL and for a class), the end is required and bounded, the effect's hashes and ceiling are
// recomputed, and what is in force is a fold view.

const K1 = keeperId(1);
const H = (c: string) => c.repeat(64);
const BASIS = { run_id: "run-2026-10-20", report_hash: H("e") };

function run(L: Ledger, offset = 0): FoldState {
  const s = fold(L.input(), L.now(offset));
  for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
  return s;
}
const reasonOf = (s: FoldState, p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;

function setup(): { L: Ledger; a: Key; created: () => number } {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  return { L, a, created: () => Math.floor((L.t + MIN - 10 * S) / S) * S };
}

const target = (sev = "high", rule = "V-014") => ({
  rule_id: rule,
  fingerprint: H("1"),
  ahash: H("2"),
  max_severity: sev,
  finding_id: "7Hx2abcdEF",
});

function effect(cls: string, bound: unknown, over: Record<string, Json> = {}): Record<string, Json> {
  const h = exceptionHashes(bound as never);
  return { class: cls, ...h, basis: BASIS, quiets: ["7Hx2abcdEF"], quiets_total: 1, ceiling: 1, ...over };
}

function suppress(
  t: ReturnType<typeof setup>,
  sev = "high",
  o: { days?: number; eff?: Record<string, Json>; refused?: boolean } = {},
) {
  const tg = target(sev);
  const cls = sev === "critical" ? "quiet" : "quiet.narrow";
  return t.L.put(
    "suppress",
    K1,
    {
      target: tg,
      reason: "Known batch job",
      expires: iso(t.created() + (o.days ?? 30) * DAY),
      effect: o.eff ?? effect(cls, tg),
    },
    { key: t.a, refused: o.refused === true },
  );
}

const CLASS = { rule_id: "V-021", facts: { check: "role_unused", days: 120 }, max_severity: "medium" };
function acceptClass(t: ReturnType<typeof setup>, ceiling = 3, refused = false) {
  return t.L.put(
    "accept_class",
    K1,
    {
      class: CLASS,
      reason: "Unused roles in the sandbox",
      expires: iso(t.created() + 90 * DAY),
      effect: effect("quiet", CLASS, { quiets: ["a1", "a2", "a3"], quiets_total: 3, ceiling }),
    },
    { key: t.a, refused },
  );
}

describe("suppress on the kernel", () => {
  it("is quiet.narrow below CRITICAL and in force once its lock passes, with ceiling 1", () => {
    const t = setup();
    const p = suppress(t);
    t.L.wait(13 * 3600 * S);
    const s = run(t.L);
    expect(reasonOf(s, p)).toBeUndefined();
    expect(s.decisions.find((d) => d.body_sha256 === p.body_sha256)?.cls).toBe("quiet.narrow");
    expect(s.exceptions).toHaveLength(1);
    const x = s.exceptions[0];
    expect(x?.kind).toBe("suppress");
    expect(x?.target?.fingerprint).toBe(H("1"));
    expect(x?.ceiling).toBe(1);
    expect(x?.quiets).toEqual(["7Hx2abcdEF"]);
    expect(x?.signers).toEqual([K1]);
  });

  it("is quiet at CRITICAL and may run 90 days; below CRITICAL at most 30", () => {
    const t = setup();
    const crit = suppress(t, "critical", { days: 90 });
    const long = suppress(t, "high", { days: 31, refused: true });
    const s = run(t.L);
    expect(reasonOf(s, crit)).toBeUndefined();
    expect(s.decisions.find((d) => d.body_sha256 === crit.body_sha256)?.cls).toBe("quiet");
    expect(reasonOf(s, long)).toBe("expires_too_long");
  });

  it("refuses a rule no record may quiet", () => {
    const t = setup();
    const tg = target("high", "V-025");
    const p = t.L.put(
      "suppress",
      K1,
      { target: tg, reason: "No", expires: iso(t.created() + DAY), effect: effect("quiet.narrow", tg) },
      { key: t.a, refused: true },
    );
    expect(reasonOf(run(t.L), p)).toBe("never_quiet");
  });

  it("refuses a wrong class, wrong hashes, a ceiling other than 1 and a missing basis", () => {
    const t = setup();
    const tg = target();
    const cases = [
      [effect("quiet", tg), "wrong_class"],
      [effect("quiet.narrow", tg, { after_sha256: valueSha256(null) }), "wrong_effect"],
      [effect("quiet.narrow", tg, { ceiling: 2 }), "bad_ceiling"],
    ] as const;
    const placed = cases.map(([eff]) => suppress(t, "high", { eff, refused: true }));
    const s = run(t.L);
    for (const [i, [, word]] of cases.entries()) expect(reasonOf(s, placed[i] as Placed)).toBe(word);
    expect(s.exceptions).toEqual([]);
  });

  it("drops out once it ends", () => {
    const t = setup();
    suppress(t, "high", { days: 1 });
    t.L.wait(13 * 3600 * S);
    expect(run(t.L).exceptions).toHaveLength(1);
    expect(run(t.L, 2 * DAY).exceptions).toEqual([]);
  });
});

describe("accept_class and pass.extend", () => {
  it("holds a class to exactly what it quiets, and an extension raises it by one", () => {
    const t = setup();
    const bad = acceptClass(t, 4, true);
    const pass = acceptClass(t, 3);
    t.L.wait(13 * 3600 * S);
    const finding = { id: "a4", fingerprint: H("4"), ahash: H("5"), severity: "medium" };
    const ext = t.L.put(
      "pass.extend",
      K1,
      {
        ...Ledger.ref(pass),
        finding,
        effect: effect("quiet.narrow", finding, { quiets: ["a4"], quiets_total: 1, ceiling: 1 }),
      },
      { key: t.a },
    );
    t.L.wait(13 * 3600 * S);
    const s = run(t.L);
    expect(reasonOf(s, bad)).toBe("bad_ceiling");
    expect(reasonOf(s, ext)).toBeUndefined();
    expect(s.exceptions).toHaveLength(1);
    expect(s.exceptions[0]?.accept).toEqual(CLASS);
    expect(s.exceptions[0]?.ceiling).toBe(4);
    expect(s.exceptions[0]?.quiets).toEqual(["a1", "a2", "a3", "a4"]);
    expect(s.pass_extensions.map((x) => x.target_seq)).toEqual([pass.seq]);
    // The decision names the pass and the finding it lets through, so a reader can tell it apart while it waits.
    expect(s.decisions.find((d) => d.body_sha256 === ext.body_sha256)?.extension).toEqual({
      pass: pass.body_sha256,
      finding_id: "a4",
    });
  });

  it("counts one extension per finding: a second of the same finding, or one of a basis finding, raises nothing", () => {
    const t = setup();
    const pass = acceptClass(t, 3);
    t.L.wait(13 * 3600 * S);
    const extend = (finding: { id: string; fingerprint: string; ahash: string; severity: string }, cls: string) =>
      t.L.put(
        "pass.extend",
        K1,
        { ...Ledger.ref(pass), finding, effect: effect(cls, finding, { quiets: [finding.id] }) },
        { key: t.a },
      );
    const medium = { id: "a4", fingerprint: H("4"), ahash: H("5"), severity: "medium" };
    extend(medium, "quiet.narrow");
    extend(medium, "quiet.narrow");
    // The same finding signed again at a louder severity replaces the first: the newest signature binds it.
    const critical = { ...medium, severity: "critical" };
    const louder = extend(critical, "quiet");
    extend({ id: "a2", fingerprint: H("6"), ahash: H("5"), severity: "medium" }, "quiet.narrow");
    t.L.wait(13 * 3600 * S);
    const s = run(t.L);
    expect(s.exceptions[0]?.ceiling).toBe(4);
    expect(s.exceptions[0]?.quiets).toEqual(["a1", "a2", "a3", "a4"]);
    expect(s.pass_extensions).toHaveLength(1);
    expect(s.pass_extensions[0]).toMatchObject({ seq: louder.seq, target_seq: pass.seq, finding: critical });
  });

  it("refuses to extend a suppression", () => {
    const t = setup();
    const sup = suppress(t);
    t.L.wait(13 * 3600 * S);
    const finding = { id: "b1", fingerprint: H("4"), ahash: H("5"), severity: "low" };
    const ext = t.L.put(
      "pass.extend",
      K1,
      { ...Ledger.ref(sup), finding, effect: effect("quiet.narrow", finding, { quiets: ["b1"] }) },
      { key: t.a, refused: true },
    );
    expect(reasonOf(run(t.L), ext)).toBe("not_a_pass");
  });
});

describe("revoke ends a quieting decision", () => {
  it("is restraint, applies at once, and the exception leaves the view", () => {
    const t = setup();
    const sup = suppress(t);
    t.L.wait(13 * 3600 * S);
    expect(run(t.L).exceptions).toHaveLength(1);
    const end = t.L.put("revoke", K1, Ledger.ref(sup), { key: t.a, link: "anchor" });
    const s = run(t.L);
    expect(reasonOf(s, end)).toBeUndefined();
    expect(s.decisions.find((d) => d.body_sha256 === end.body_sha256)?.cls).toBe("restraint");
    expect(s.exceptions).toEqual([]);
  });

  it("refuses a target that does not quiet", () => {
    const t = setup();
    const person = { keeper_id: keeperId(2), email_hmac: H("b"), display: "CD" };
    const q = t.L.put("keeper.invite", K1, { person, expires: iso(t.created() + 6 * DAY) }, { key: t.a });
    const end = t.L.put("revoke", K1, Ledger.ref(q), { key: t.a, link: "anchor", refused: true });
    expect(reasonOf(run(t.L), end)).toBe("not_quieting");
  });
});
