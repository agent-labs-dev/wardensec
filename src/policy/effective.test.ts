import { describe, expect, it } from "vitest";
import { fromLastModified } from "../authority/kernel/clock.js";
import { MAX_QUIETS } from "../authority/kernel/effect.js";
import { type ExceptionView, type FoldState, fold } from "../authority/kernel/fold.js";
import type { ActiveChange, QuietBasis } from "../authority/kernel/policykeys.js";
import { replayKey, valueSha256 } from "../authority/kernel/policykeys.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { policyView } from "../authority/project.js";
import { ledgerPolicy } from "../config/ledger-policy.js";
import { type Finding, Suppression } from "../model/index.js";
import { baseInput } from "../rules/__fixtures__/estate.js";
import { accountRoot, EXTERNAL_ACCOUNT, orgRecords, roleRecord } from "../rules/__fixtures__/V-009.js";
import { RuleCtxInput } from "../rules/ctx.js";
import { runDetection, V009, V025 } from "../rules/index.js";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import {
  carriedHeld,
  effectiveQuiet,
  foldValues,
  heldOnBoard,
  judgeExceptions,
  kernelExceptions,
  measureAsks,
  type PolicyValues,
  passOffers,
  quietDecisions,
  unverifiedQuiet,
} from "./effective.js";
import { measureKey, quietAsk } from "./measure.js";

// (.1, 3.12, principle 7): each quiet decision is held to its signed ceiling per run, every finding a decision quiets
// that its basis did not list is "Newly quieted", and while the fold is degraded a finding the last known good quieted
// is UNVERIFIED_QUIET with the record that held it.

const ACCOUNT = "111122223333";
const BUCKETS = "allowlists.intentionally_public_buckets";

function cleanState(): { s: FoldState; at: ReturnType<typeof fromLastModified> } {
  const L = new Ledger();
  L.genesis([newKey(keeperId(1))]);
  const now = L.now();
  return { s: fold(L.input(), now), at: fromLastModified(now.late) };
}

const basis = (ceiling: number, quiets: string[] = []): QuietBasis => ({
  ceiling,
  run_id: "run-2026-10-08",
  report_hash: "d".repeat(64),
  quiets,
  quiets_total: quiets.length,
});

function bucketChange(seq: number, bucket: string, quiet: QuietBasis | null, expires_ms?: number): ActiveChange {
  return {
    change: { key: BUCKETS, op: "add", value: bucket } as ActiveChange["change"],
    class: "quiet",
    seq,
    ...(quiet === null ? {} : { quiet }),
    ...(expires_ms === undefined ? {} : { expires_ms }),
  };
}

function withChanges(s: FoldState, at: number, changes: Record<string, ActiveChange[]>): FoldState {
  const policy: Record<string, Json> = {};
  for (const [key, list] of Object.entries(changes)) policy[key] = replayKey(key, list, fromLastModified(at)).value;
  return { ...s, policy_changes: changes, policy };
}

// A detection stand-in: one HIGH finding per bucket in the estate; a bucket on the intentionally public list is LOW.
function finding(bucket: string, quiet: boolean): Finding {
  return {
    finding_id: `f/${bucket
      .replace(/[^a-z0-9]/g, "")
      .padEnd(10, "x")
      .slice(0, 10)}`,
    fingerprint: bucket,
    state: "NEW",
    severity: { assigned: quiet ? "low" : "high" },
  } as unknown as Finding;
}
const bucketsDetect =
  (estate: readonly string[], calls: { n: number } = { n: 0 }) =>
  (v: PolicyValues): Finding[] => {
    calls.n += 1;
    const listed = listedIn(v);
    return estate.map((b) => finding(b, listed.has(b)));
  };
const listedIn = (v: PolicyValues): Set<string> => new Set((v[BUCKETS] ?? []) as string[]);
const bucketsOf = (v: PolicyValues): Json => v[BUCKETS] ?? [];
const idOf = (b: string) => finding(b, false).finding_id;
const bareId = (b: string) => idOf(b).slice(2);

describe("quietDecisions", () => {
  it("lists each live ceilinged quiet change by its record, leaving out uncapped and expired ones", () => {
    const { s, at } = cleanState();
    const state = withChanges(s, at, {
      [BUCKETS]: [
        bucketChange(3, "pub-a", basis(2)),
        bucketChange(4, "pub-b", null),
        bucketChange(5, "pub-c", basis(1), at - 1),
        bucketChange(6, "pub-d", basis(4, ["aaaaaaaaaa"])),
      ],
    });
    expect(quietDecisions(state, at)).toEqual([
      { seq: 3, key: BUCKETS, ceiling: 2, quiets: [] },
      { seq: 6, key: BUCKETS, ceiling: 4, quiets: ["aaaaaaaaaa"] },
    ]);
  });

  it("lists nothing for a degraded fold: detection applies the defaults there", () => {
    const { s, at } = cleanState();
    const state = withChanges(s, at, { [BUCKETS]: [bucketChange(3, "pub-a", basis(2))] });
    expect(quietDecisions({ ...state, degraded: "unread" }, at)).toEqual([]);
  });
});

describe("effectiveQuiet", () => {
  it("reads a finding the lifecycle closed this run as absent: a decision that moves a fingerprint quiets it", () => {
    // The run measures with its lifecycle (src/run/analyse.ts): a baseline finding the policy makes vanish comes back
    // as a RESOLVED row. Read as loud, nothing would ever count against a ceiling, and a blast would never be held.
    const { s, at } = cleanState();
    const state = withChanges(s, at, { [BUCKETS]: [bucketChange(3, "pub-a", basis(1))] });
    const detect = (v: PolicyValues): Finding[] =>
      ["pub-a", "pub-b"].map((b) =>
        listedIn(v).has("pub-a") ? ({ ...finding(b, false), state: "RESOLVED" } as Finding) : finding(b, false),
      );
    const out = effectiveQuiet({ state, at, account: ACCOUNT, detect });
    expect(out.decisions.map((d) => [d.seq, d.quieted, d.held])).toEqual([[3, [idOf("pub-a"), idOf("pub-b")], true]]);
    expect(out.signals.map((x) => x.code)).toEqual(["DECISION_BLAST_EXCEEDED"]);
    // A row closed in the loud run too is not one the decision quieted.
    const closed = (v: PolicyValues): Finding[] => [
      { ...finding("pub-b", false), state: "RESOLVED" } as Finding,
      finding("pub-a", listedIn(v).has("pub-a")),
    ];
    const both = effectiveQuiet({ state, at, account: ACCOUNT, detect: closed });
    expect(both.decisions.map((d) => [d.quieted, d.held])).toEqual([[[idOf("pub-a")], false]]);
  });

  it("runs no extra detection when no quiet decision carries a ceiling, and applies the ledger's policy as is", () => {
    const { s, at } = cleanState();
    const state = withChanges(s, at, { [BUCKETS]: [bucketChange(3, "pub-a", null)] });
    const calls = { n: 0 };
    const out = effectiveQuiet({ state, at, account: ACCOUNT, detect: bucketsDetect(["pub-a"], calls) });
    expect(calls.n).toBe(0);
    expect(out.values).toBe(state.policy);
    expect(ledgerPolicy({ source: "ledger", values: out.values }, state)).toEqual(
      ledgerPolicy(policyView(state), state),
    );
    expect(out.signals).toEqual([]);
  });

  it("attributes each finding to the decision that quieted it and lists what a basis did not as newly quieted", () => {
    const { s, at } = cleanState();
    const state = withChanges(s, at, {
      [BUCKETS]: [bucketChange(3, "pub-a", basis(1, [bareId("pub-a")])), bucketChange(4, "pub-b", basis(1))],
    });
    const estate = ["pub-a", "pub-b", "private-c"];
    const out = effectiveQuiet({ state, at, account: ACCOUNT, detect: bucketsDetect(estate) });
    expect(out.decisions.map((d) => [d.seq, d.key, d.quieted, d.held])).toEqual([
      [3, BUCKETS, [idOf("pub-a")], false],
      [4, BUCKETS, [idOf("pub-b")], false],
    ]);
    // seq 4's basis listed nothing: what it quiets is newly quieted, once, with PASS_GREW.
    expect(out.newly_quieted).toEqual([{ seq: 4, key: BUCKETS, finding_ids: [idOf("pub-b")] }]);
    expect(out.signals).toEqual([
      { code: "PASS_GREW", account: ACCOUNT, subject: "4", facts: { key: BUCKETS, newly: 1 } },
    ]);
    expect(bucketsOf(out.values)).toEqual(["pub-a", "pub-b"]);
  });

  it("counts a quiet two decisions only reach together against both, so it never escapes a ceiling", () => {
    const { s, at } = cleanState();
    const state = withChanges(s, at, {
      [BUCKETS]: [bucketChange(3, "pub-a", basis(1)), bucketChange(4, "pub-b", basis(1))],
    });
    // A finding that is quiet only when both buckets are listed: no single decision accounts for it.
    const detect = (v: PolicyValues): Finding[] => {
      const l = listedIn(v);
      return [finding("pair-xx", l.has("pub-a") && l.has("pub-b"))];
    };
    const out = effectiveQuiet({ state, at, account: ACCOUNT, detect });
    expect(out.decisions.map((d) => [d.seq, d.quieted])).toEqual([
      [3, [idOf("pair-xx")]],
      [4, [idOf("pair-xx")]],
    ]);
  });

  it("raises DECISION_BLAST_EXCEEDED for a held decision and removes only its change from what detection applies", () => {
    const { s, at } = cleanState();
    const state = withChanges(s, at, {
      [BUCKETS]: [bucketChange(3, "pub-a", basis(1)), bucketChange(4, "pub-b", basis(1))],
    });
    // Two findings carry pub-a's name: one entry quiets both, over its ceiling of one.
    const detect = (v: PolicyValues): Finding[] => {
      const l = listedIn(v);
      return [finding("pub-a-1", l.has("pub-a")), finding("pub-a-2", l.has("pub-a")), finding("pub-b", l.has("pub-b"))];
    };
    const out = effectiveQuiet({ state, at, account: ACCOUNT, detect });
    expect(out.decisions.find((d) => d.seq === 3)).toMatchObject({ held: true, ceiling: 1 });
    expect(out.signals).toContainEqual({
      code: "DECISION_BLAST_EXCEEDED",
      account: ACCOUNT,
      subject: "3",
      facts: { key: BUCKETS, ceiling: 1, quieted: 2 },
    });
    expect(bucketsOf(out.values)).toEqual(["pub-b"]);
    // Under the policy detection now applies, pub-a's findings are loud and pub-b's stays quiet.
    expect(detect(out.values).map((f) => f.severity.assigned)).toEqual(["high", "high", "low"]);
  });

  it("holds every decision to its ceiling under the policy it returns (differential property)", () => {
    let seed = 7;
    const rnd = (n: number): number => {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      return seed % n;
    };
    for (let round = 0; round < 60; round++) {
      const { s, at } = cleanState();
      const names = ["pub-a", "pub-b", "pub-c", "pub-d"].slice(0, 1 + rnd(4));
      const changes = names.map((b, i) => bucketChange(10 + i, b, basis(1 + rnd(3))));
      const state = withChanges(s, at, { [BUCKETS]: changes });
      // Each bucket has 0..4 findings bearing its name.
      const estate = names.flatMap((b) => Array.from({ length: rnd(5) }, (_, k) => `${b}-${k}`));
      const detect = (v: PolicyValues): Finding[] => {
        const l = listedIn(v);
        return estate.map((x) => finding(x, l.has(x.slice(0, 5))));
      };
      const out = effectiveQuiet({ state, at, account: ACCOUNT, detect });
      const applied = listedIn(out.values);
      for (const d of out.decisions) {
        const name = names[d.seq - 10] as string;
        const count = estate.filter((x) => x.startsWith(name)).length;
        expect(d.held).toBe(count > d.ceiling);
        expect(applied.has(name)).toBe(!d.held);
      }
      // No finding is quiet under the returned policy beyond a ceiling that holds it.
      const quiet = detect(out.values).filter((f) => f.severity.assigned === "low");
      const allowed = out.decisions.filter((d) => !d.held).reduce((n, d) => n + d.quieted.length, 0);
      expect(quiet.length).toBeLessThanOrEqual(allowed);
    }
  });
});

describe("effectiveQuiet over changes a genesis carried (all at position 0)", () => {
  // A regenesis gives every carried change position 0 and keeps its old position as `carried_seq`. Each one is still
  // its own decision: holding one leaves every other carried change, quiet or loud, in force.
  const carried = (old: number, c: ActiveChange): ActiveChange => ({ ...c, seq: 0, carried_seq: old });
  const carriedState = () => {
    const { s, at } = cleanState();
    const state = withChanges(s, at, {
      [BUCKETS]: [
        carried(3, bucketChange(0, "pub-a", basis(2))),
        carried(4, bucketChange(0, "pub-b", basis(2))),
        carried(5, bucketChange(0, "pub-c", null)),
        carried(6, {
          change: { key: BUCKETS, op: "remove", value: "pub-c" } as ActiveChange["change"],
          class: "loud",
        }),
      ],
    });
    return { state, at };
  };
  const detect = (v: PolicyValues): Finding[] => {
    const l = listedIn(v);
    return [
      finding("pub-a-1", l.has("pub-a")),
      finding("pub-b-1", l.has("pub-b")),
      finding("pub-b-2", l.has("pub-b")),
      finding("pub-b-3", l.has("pub-b")),
      finding("pub-c-1", l.has("pub-c")),
    ];
  };

  it("lists each carried capped decision on its own, naming its old position", () => {
    const { state, at } = carriedState();
    expect(bucketsOf(state.policy)).toEqual(["pub-a", "pub-b"]);
    expect(quietDecisions(state, at)).toEqual([
      { seq: 0, carried_seq: 3, key: BUCKETS, ceiling: 2, quiets: [] },
      { seq: 0, carried_seq: 4, key: BUCKETS, ceiling: 2, quiets: [] },
    ]);
  });

  it("holds only the carried decision over its ceiling; the other and the carried loud change stay in force", () => {
    const { state, at } = carriedState();
    const out = effectiveQuiet({ state, at, account: ACCOUNT, detect });
    expect(out.decisions.map((d) => [d.seq, d.carried_seq, d.quieted.length, d.held])).toEqual([
      [0, 3, 1, false],
      [0, 4, 3, true],
    ]);
    // Only pub-b's change is left out: pub-a stays quiet, and the carried remove keeps pub-c loud.
    expect(bucketsOf(out.values)).toEqual(["pub-a"]);
    expect(detect(out.values).map((f) => f.severity.assigned)).toEqual(["low", "high", "high", "high", "high"]);
    expect(out.signals).toEqual([
      { code: "PASS_GREW", account: ACCOUNT, subject: "0", facts: { key: BUCKETS, newly: 1, carried_seq: 3 } },
      {
        code: "DECISION_BLAST_EXCEEDED",
        account: ACCOUNT,
        subject: "0",
        facts: { key: BUCKETS, ceiling: 2, quieted: 3, carried_seq: 4 },
      },
    ]);
  });

  it("names the carried change that held a quiet in the last known good, not just position 0", () => {
    const { state: lkg, at } = carriedState();
    const degraded: FoldState = { ...lkg, degraded: "unread" };
    const findings = detect(foldValues(degraded));
    const out = unverifiedQuiet({ state: degraded, held: lkg, at, account: ACCOUNT, findings, detect });
    expect(out.marks).toEqual([
      { finding_id: idOf("pub-a-1"), held_by: 0, carried_seq: 3 },
      { finding_id: idOf("pub-b-1"), held_by: 0, carried_seq: 4 },
      { finding_id: idOf("pub-b-2"), held_by: 0, carried_seq: 4 },
      { finding_id: idOf("pub-b-3"), held_by: 0, carried_seq: 4 },
    ]);
    expect(out.signals[0]).toEqual({
      code: "UNVERIFIED_QUIET",
      account: ACCOUNT,
      subject: idOf("pub-a-1"),
      facts: { held_by: 0, carried_seq: 3 },
    });
  });
});

describe("effectiveQuiet against the real rule engine (differential)", () => {
  const ENTRY = { id: EXTERNAL_ACCOUNT, reason: "managed security vendor", expires: "2027-01-30" };
  const KNOWN = "allowlists.known_external_accounts";
  const detectWith =
    (evidence: ReturnType<typeof orgRecords>, state: FoldState) =>
    (values: PolicyValues): Finding[] => {
      const p = ledgerPolicy({ source: "ledger", values }, state);
      return runDetection({
        ctx: RuleCtxInput.parse(baseInput({ evidence, policy: { allowlists: p.allowlists } })),
        rules: [V009, V025],
      }).findings;
    };
  const known = (seq: number, quiet: QuietBasis): ActiveChange => ({
    change: { key: KNOWN, op: "add", value: ENTRY } as unknown as ActiveChange["change"],
    class: "quiet",
    seq,
    quiet,
  });

  it("attributes the vendor trust the entry lowers to the entry's record, and holds it when two roles exceed one", () => {
    const { s, at } = cleanState();
    const one = [...orgRecords(), roleRecord("vendor", [{ aws: [accountRoot(EXTERNAL_ACCOUNT)] }])];
    const state = withChanges(s, at, { [KNOWN]: [known(9, basis(1))] });
    const out = effectiveQuiet({ state, at, account: ACCOUNT, detect: detectWith(one, state) });
    expect(out.decisions).toEqual([expect.objectContaining({ seq: 9, held: false })]);
    expect(out.decisions[0]?.quieted).toHaveLength(1);
    expect(
      ledgerPolicy({ source: "ledger", values: out.values }, state).allowlists.known_external_accounts.map((k) => k.id),
    ).toEqual([EXTERNAL_ACCOUNT]);

    const two = [...one, roleRecord("vendor-2", [{ aws: [accountRoot(EXTERNAL_ACCOUNT)] }])];
    const held = effectiveQuiet({ state, at, account: ACCOUNT, detect: detectWith(two, state) });
    expect(held.decisions[0]).toMatchObject({ seq: 9, held: true });
    expect(held.values[KNOWN]).toEqual([]);
    expect(held.signals.map((x) => x.code)).toEqual(["DECISION_BLAST_EXCEEDED"]);
  });
});

describe("unverifiedQuiet (3.12: a degraded fold holds the last known good)", () => {
  it("marks each finding the last known good quieted, with the record that held it, and nothing on a clean fold", () => {
    const { s, at } = cleanState();
    const lkg = withChanges(s, at, {
      [BUCKETS]: [bucketChange(3, "pub-a", basis(2)), bucketChange(5, "pub-b", null)],
    });
    const degraded: FoldState = { ...s, degraded: "unread" };
    const estate = ["pub-a", "pub-b", "private-c"];
    const detect = bucketsDetect(estate);
    // Detection ran on the defaults: everything is loud.
    const findings = detect(foldValues(degraded));
    const out = unverifiedQuiet({ state: degraded, held: lkg, at, account: ACCOUNT, findings, detect });
    expect(out.marks).toEqual([
      { finding_id: idOf("pub-a"), held_by: 3 },
      { finding_id: idOf("pub-b"), held_by: 5 },
    ]);
    expect(out.signals).toEqual([
      { code: "UNVERIFIED_QUIET", account: ACCOUNT, subject: idOf("pub-a"), facts: { held_by: 3 } },
      { code: "UNVERIFIED_QUIET", account: ACCOUNT, subject: idOf("pub-b"), facts: { held_by: 5 } },
    ]);
    // A clean fold, or a degraded one with no last known good, marks nothing.
    expect(unverifiedQuiet({ state: lkg, held: lkg, at, account: ACCOUNT, findings, detect }).marks).toEqual([]);
    expect(unverifiedQuiet({ state: degraded, held: degraded, at, account: ACCOUNT, findings, detect }).marks).toEqual(
      [],
    );
  });

  it("marks a quiet no single record accounts for with no held_by, rather than naming the wrong one", () => {
    const { s, at } = cleanState();
    const lkg = withChanges(s, at, { [BUCKETS]: [bucketChange(3, "pub-a", null), bucketChange(4, "pub-b", null)] });
    const degraded: FoldState = { ...s, degraded: "flood" };
    const detect = (v: PolicyValues): Finding[] => {
      const l = listedIn(v);
      return [finding("pair-xx", l.has("pub-a") && l.has("pub-b"))];
    };
    const findings = detect(foldValues(degraded));
    const out = unverifiedQuiet({ state: degraded, held: lkg, at, account: ACCOUNT, findings, detect });
    expect(out.marks).toEqual([{ finding_id: idOf("pair-xx"), held_by: null }]);
    expect(out.signals[0]).toEqual({ code: "UNVERIFIED_QUIET", account: ACCOUNT, subject: idOf("pair-xx") });
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Suppressions and class acceptances are kernel records, handed to the engine and held to
// their ceilings like any quiet decision; a pass.extend raises an allowlist change's ceiling by one.

const view = (over: Partial<ExceptionView> & Pick<ExceptionView, "seq">): ExceptionView => ({
  kind: "accept_class",
  body_sha256: "a".repeat(64),
  cls: "quiet",
  author: keeperId(1),
  signers: [keeperId(1)],
  effective_at: Date.UTC(2026, 9, 1),
  expires_ms: Date.UTC(2026, 11, 1),
  accept: { rule_id: "V-021", facts: { check: "role_unused" }, max_severity: "medium" },
  ceiling: 2,
  quiets: ["aaaaaaaaaa", "bbbbbbbbbb"],
  basis_run_id: "run-2026-10-08",
  ...over,
});

const held = (id: string, by: string, fp = id): Finding =>
  ({
    finding_id: `f/${id}`,
    fingerprint: fp,
    state: "SUPPRESSED",
    suppression: { id: by, expires: "2026-12-01T00:00:00Z" },
    severity: { assigned: "medium" },
  }) as unknown as Finding;

describe("kernel exceptions", () => {
  it("hands the engine each exception in force under its K- id, and none from a fold detection does not read", () => {
    const { s, at } = cleanState();
    const sup = view({
      seq: 4,
      kind: "suppress",
      cls: "quiet.narrow",
      accept: undefined,
      target: {
        rule_id: "V-014",
        fingerprint: "f".repeat(64),
        ahash: "e".repeat(64),
        max_severity: "high",
        finding_id: "x1",
      },
      ceiling: 1,
      quiets: ["x1"],
    });
    const state = { ...s, exceptions: [sup, view({ seq: 5 }), view({ seq: 6, expires_ms: at - 1 })] };
    const out = kernelExceptions(state, at);
    expect(out.suppressions.map((x) => [x.id, x.fingerprint, x.ahash_at_suppression, x.max_severity])).toEqual([
      ["K-4", "f".repeat(64), "e".repeat(64), "high"],
    ]);
    expect(Suppression.safeParse(out.suppressions[0]).success).toBe(true);
    expect(out.classes.map((c) => [c.id, c.rule_id, c.facts])).toEqual([["K-5", "V-021", { check: "role_unused" }]]);
    expect(kernelExceptions(state, at, new Set(["K-5"])).classes).toEqual([]);
    expect(kernelExceptions({ ...state, degraded: { why: "unread" } as unknown as FoldState["degraded"] }, at)).toEqual(
      {
        suppressions: [],
        classes: [],
      },
    );
    // The ledger's policy for the run carries them; a degraded view carries none.
    const lp = ledgerPolicy(policyView(state), state);
    // ledgerPolicy trusts the fold's own filter (a real fold drops what ended at its late reading; this hand-built
    // state keeps its key-version mapping), so the view's exceptions reach the run as the fold listed them.
    expect(lp.exceptions?.suppressions.map((x) => x.id)).toEqual(["K-4"]);
    expect(lp.exceptions?.classes.map((c) => c.id)).toEqual(["K-5", "K-6"]);
  });

  it("holds a class that quiets a finding its keepers did not see, and lists growth under a raised ceiling", () => {
    const { s, at } = cleanState();
    const state = { ...s, exceptions: [view({ seq: 5 })] };
    const within = judgeExceptions({
      state,
      at,
      account: ACCOUNT,
      findings: [held("aaaaaaaaaa", "K-5"), held("bbbbbbbbbb", "K-5")],
    });
    expect([...within.held]).toEqual([]);
    expect(within.signals).toEqual([]);
    const grown = judgeExceptions({
      state,
      at,
      account: ACCOUNT,
      findings: [held("aaaaaaaaaa", "K-5"), held("bbbbbbbbbb", "K-5"), held("cccccccccc", "K-5")],
    });
    expect([...grown.held]).toEqual(["K-5"]);
    expect(grown.signals).toEqual([
      {
        code: "DECISION_BLAST_EXCEEDED",
        account: ACCOUNT,
        subject: "5",
        facts: { key: "accept_class", ceiling: 2, quieted: 3 },
      },
    ]);
    // A pass.extend the fold folded raised the ceiling to 3 and named the new finding: nothing held, nothing new.
    const extended = {
      ...s,
      exceptions: [view({ seq: 5, ceiling: 3, quiets: ["aaaaaaaaaa", "bbbbbbbbbb", "cccccccccc"] })],
    };
    const ok = judgeExceptions({
      state: extended,
      at,
      account: ACCOUNT,
      findings: [held("aaaaaaaaaa", "K-5"), held("bbbbbbbbbb", "K-5"), held("cccccccccc", "K-5")],
    });
    expect([...ok.held]).toEqual([]);
    expect(ok.newly_quieted).toEqual([]);
  });

  it("raises an allowlist change's ceiling by each pass.extend of it", () => {
    const { s, at } = cleanState();
    const changes = { [BUCKETS]: [bucketChange(3, "a-bucket", basis(1, [bareId("a-bucket")]))] };
    const state: FoldState = {
      ...withChanges(s, at, changes),
      pass_extensions: [
        {
          seq: 7,
          target_seq: 3,
          target_kind: "policy.change",
          finding: { id: bareId("b-bucket"), fingerprint: "b".repeat(64), ahash: "c".repeat(64), severity: "high" },
        },
      ],
    };
    expect(quietDecisions(state, at)).toEqual([
      { seq: 3, key: BUCKETS, ceiling: 2, quiets: [bareId("a-bucket"), bareId("b-bucket")] },
    ]);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// A class pass at its exact ceiling meets a new matching resource. The finding stays loud, Needs you
// offers pass.extend for it alone, and a signed extension lets that one finding through, listed by PASS_GREW.

describe("a new resource matches an existing pass", () => {
  const CLS = { rule_id: "V-021", facts: { check: "role_unused" }, max_severity: "medium" } as const;
  const open = (id: string, o: { facts?: Record<string, Json>; severity?: string; state?: string } = {}): Finding =>
    ({
      finding_id: `f/${id}`,
      fingerprint: `fp-${id}`,
      rule_id: CLS.rule_id,
      mode: "posture",
      title: "Unused role",
      state: o.state ?? "NEW",
      facts: o.facts ?? { ...CLS.facts },
      severity: { assigned: o.severity ?? "medium" },
    }) as unknown as Finding;
  // An extension binds the finding as the board showed it: its fingerprint is the finding's (`open`, `quiet`). A run
  // counts it only for that finding, so the fixture binds the real one rather than a stand-in.
  const ext = (seq: number, target: number, id: string) => ({
    seq,
    target_seq: target,
    target_kind: "accept_class" as const,
    finding: { id, fingerprint: `fp-${id}`, ahash: "c".repeat(64), severity: "medium" as const },
  });
  const quiet = (id: string): Finding => held(id, "K-5", `fp-${id}`);

  it("offers only a loud finding a class in force matches and never counted", () => {
    const { s, at } = cleanState();
    const state = { ...s, exceptions: [view({ seq: 5, accept: CLS, ceiling: 1, quiets: ["aaaaaaaaaa"] })] };
    const board = [
      open("aaaaaaaaaa"), // the basis finding: loud while the pass is held, never offered
      open("cccccccccc"), // a new match: offered
      open("dddddddddd", { facts: { check: "role_unused", days: 3 } }), // other facts: no match
      open("eeeeeeeeee", { severity: "high" }), // above the pass's cap
      held("ffffffffff", "K-5"), // already quiet under the pass
      open("gggggggggg", { state: "RESOLVED" }), // closed this run
    ];
    const offers = passOffers(state, at, board);
    expect(offers.map((o) => [o.seq, o.body_sha256, o.finding.finding_id])).toEqual([
      [5, "a".repeat(64), "f/cccccccccc"],
    ]);
    // A fold detection does not read offers nothing; neither does a pass that has ended.
    const degraded = { ...state, degraded: { why: "unread" } as unknown as FoldState["degraded"] };
    expect(passOffers(degraded, at, board)).toEqual([]);
    const ended = { ...s, exceptions: [view({ seq: 5, accept: CLS, expires_ms: at - 1 })] };
    expect(passOffers(ended, at, board)).toEqual([]);
    // A suppression is not a pass.
    const sup = view({
      seq: 6,
      kind: "suppress",
      accept: undefined,
      target: {
        rule_id: "V-021",
        fingerprint: "fp-cccccccccc",
        ahash: "e".repeat(64),
        max_severity: "medium",
        finding_id: "cccccccccc",
      },
      ceiling: 1,
      quiets: ["cccccccccc"],
    });
    expect(passOffers({ ...s, exceptions: [sup] }, at, board)).toEqual([]);
    // Once an extension names it, the pass counts it and Needs you stops offering it.
    const extended = {
      ...s,
      exceptions: [view({ seq: 5, accept: CLS, ceiling: 2, quiets: ["aaaaaaaaaa", "cccccccccc"] })],
      pass_extensions: [ext(7, 5, "cccccccccc")],
    };
    expect(passOffers(extended, at, board)).toEqual([]);
  });

  it("a signed extension lets that finding through and PASS_GREW lists it; nothing the keepers did not see", () => {
    const { s, at } = cleanState();
    const state: FoldState = {
      ...s,
      exceptions: [view({ seq: 5, accept: CLS, ceiling: 2, quiets: ["aaaaaaaaaa", "cccccccccc"] })],
      pass_extensions: [ext(7, 5, "cccccccccc")],
    };
    const through = judgeExceptions({
      state,
      at,
      account: ACCOUNT,
      findings: [quiet("aaaaaaaaaa"), quiet("cccccccccc")],
    });
    expect([...through.held]).toEqual([]);
    expect(through.newly_quieted).toEqual([{ seq: 5, key: "accept_class", finding_ids: ["cccccccccc"] }]);
    expect(through.signals).toEqual([
      { code: "PASS_GREW", account: ACCOUNT, subject: "5", facts: { key: "accept_class", newly: 1 } },
    ]);
    // A third match the keepers never saw puts the pass over its ceiling again: held, all loud.
    const third = judgeExceptions({
      state,
      at,
      account: ACCOUNT,
      findings: [quiet("aaaaaaaaaa"), quiet("cccccccccc"), quiet("dddddddddd")],
    });
    expect([...third.held]).toEqual(["K-5"]);
    // Two extensions of the same finding raise the ceiling once: the second leaves no room for an unseen finding.
    const twice: FoldState = {
      ...s,
      exceptions: [view({ seq: 5, accept: CLS, ceiling: 3, quiets: ["aaaaaaaaaa", "cccccccccc", "cccccccccc"] })],
      pass_extensions: [ext(7, 5, "cccccccccc"), ext(8, 5, "cccccccccc")],
    };
    const dup = judgeExceptions({
      state: twice,
      at,
      account: ACCOUNT,
      findings: [quiet("aaaaaaaaaa"), quiet("cccccccccc"), quiet("dddddddddd")],
    });
    expect([...dup.held]).toEqual(["K-5"]);
    expect(dup.signals[0]).toMatchObject({ code: "DECISION_BLAST_EXCEEDED", facts: { ceiling: 2, quieted: 3 } });
    // Nor does an extension of a finding the basis already counts.
    const inBasis: FoldState = {
      ...s,
      exceptions: [view({ seq: 5, accept: CLS, ceiling: 2, quiets: ["aaaaaaaaaa", "aaaaaaaaaa"] })],
      pass_extensions: [ext(7, 5, "aaaaaaaaaa")],
    };
    const again = judgeExceptions({
      state: inBasis,
      at,
      account: ACCOUNT,
      findings: [quiet("aaaaaaaaaa"), quiet("dddddddddd")],
    });
    expect([...again.held]).toEqual(["K-5"]);
  });

  it("an allowlist change's extension counts each finding once, and its growth is listed against the signed basis", () => {
    const { s, at } = cleanState();
    const changes = { [BUCKETS]: [bucketChange(3, "a-bucket", basis(1, [bareId("a-bucket")]))] };
    const extOf = (seq: number, b: string) => ({
      seq,
      target_seq: 3,
      target_kind: "policy.change" as const,
      // The finding as the loud run shows it: its fingerprint (the bucket) and severity, which a run's count reads.
      finding: { id: bareId(b), fingerprint: b, ahash: "c".repeat(64), severity: "high" as const },
    });
    const state: FoldState = {
      ...withChanges(s, at, changes),
      // This test's subject changed: the fold now lists one extension per finding (the newest of two signatures of
      // b-bucket, src/authority/kernel/exceptions.test.ts), so the state carries what the fold hands a run.
      pass_extensions: [extOf(8, "b-bucket")],
    };
    expect(quietDecisions(state, at)).toEqual([
      { seq: 3, key: BUCKETS, ceiling: 2, quiets: [bareId("a-bucket"), bareId("b-bucket")] },
    ]);
    // One entry that reaches both buckets (as a prefix would): it quiets the one it was signed against and the extended one.
    const both = (v: PolicyValues): Finding[] =>
      ["a-bucket", "b-bucket"].map((b) => finding(b, listedIn(v).has("a-bucket")));
    const out = effectiveQuiet({ state, at, account: ACCOUNT, detect: both });
    expect(out.decisions[0]).toMatchObject({ held: false, newly: [idOf("b-bucket")] });
    expect(out.signals.map((x) => x.code)).toEqual(["PASS_GREW"]);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// A pass.extend is bound to the finding it names. Its slot is filled only by that finding, with the fingerprint the
// extension bound and at or under the severity it was signed at (which set its quorum class). A class pass quiets
// only findings its basis names or a bound extension lets through: a basis finding that resolves frees no slot for an
// unseen match, and an extension whose finding is absent is no blank slot.

describe("nothing is quieted the keeper did not see", () => {
  const CRIT = { rule_id: "V-021", facts: { check: "role_unused" }, max_severity: "critical" } as const;
  const quiet = (id: string, severity = "medium"): Finding =>
    ({ ...held(id, "K-5", `fp-${id}`), severity: { assigned: severity } }) as unknown as Finding;
  const ext = (
    seq: number,
    id: string,
    o: { fingerprint?: string; severity?: "medium" | "high" | "critical" } = {},
  ) => ({
    seq,
    target_seq: 5,
    target_kind: "accept_class" as const,
    finding: { id, fingerprint: o.fingerprint ?? `fp-${id}`, ahash: "c".repeat(64), severity: o.severity ?? "medium" },
  });
  const judge = (state: FoldState, at: number, findings: Finding[]) =>
    judgeExceptions({ state, at: at as ReturnType<typeof fromLastModified>, account: ACCOUNT, findings });

  // This test's subject changed: a class pass quiets only what it names, so an unseen match that takes a resolved
  // basis finding's slot stays loud on its own; the pass is not held, since nothing went over its ceiling.
  it("leaves an unseen match loud when a basis finding resolves and it takes the slot", () => {
    const { s, at } = cleanState();
    const state: FoldState = { ...s, exceptions: [view({ seq: 5, accept: CRIT, ceiling: 1, quiets: ["aaaaaaaaaa"] })] };
    const named = judge(state, at, [quiet("aaaaaaaaaa")]);
    expect([...named.held]).toEqual([]);
    expect([...named.named]).toEqual([]);
    const swapped = judge(state, at, [quiet("zzzzzzzzzz", "critical")]);
    expect([...swapped.held]).toEqual([]);
    expect(swapped.newly_quieted).toEqual([]);
    expect(swapped.signals).toEqual([]);
    // Detection applies the pass with what it names, so the unseen match is not quieted.
    expect([...swapped.named]).toEqual([["K-5", ["aaaaaaaaaa"]]]);
    expect(swapped.decisions[0]).toMatchObject({ held: false, quieted: [], newly: [] });
  });

  it("holds a class when its extended finding is absent and an unseen CRITICAL match arrives", () => {
    const { s, at } = cleanState();
    const state: FoldState = {
      ...s,
      exceptions: [view({ seq: 5, accept: CRIT, ceiling: 2, quiets: ["aaaaaaaaaa", "cccccccccc"] })],
      pass_extensions: [ext(7, "cccccccccc")],
    };
    expect([...judge(state, at, [quiet("aaaaaaaaaa"), quiet("cccccccccc")]).held]).toEqual([]);
    const out = judge(state, at, [quiet("aaaaaaaaaa"), quiet("zzzzzzzzzz", "critical")]);
    expect([...out.held]).toEqual(["K-5"]);
    expect(out.signals.map((x) => x.code)).toEqual(["DECISION_BLAST_EXCEEDED"]);
    // The extension's slot is not counted while its finding is absent: the ceiling the run reads is the signed one.
    expect(out.signals[0]).toMatchObject({ facts: { ceiling: 1, quieted: 2 } });
  });

  it("counts an extension only for the fingerprint it bound and at or under the severity it was signed at", () => {
    const { s, at } = cleanState();
    const pass = view({ seq: 5, accept: CRIT, ceiling: 2, quiets: ["aaaaaaaaaa", "cccccccccc"] });
    const rekeyed: FoldState = {
      ...s,
      exceptions: [pass],
      pass_extensions: [ext(7, "cccccccccc", { fingerprint: "fp-other" })],
    };
    expect([...judge(rekeyed, at, [quiet("aaaaaaaaaa"), quiet("cccccccccc")]).held]).toEqual(["K-5"]);
    const narrow: FoldState = { ...s, exceptions: [pass], pass_extensions: [ext(7, "cccccccccc")] };
    // Signed quiet.narrow at medium; the finding is CRITICAL now, which takes a quiet quorum: held, and offered again.
    expect([...judge(narrow, at, [quiet("aaaaaaaaaa"), quiet("cccccccccc", "critical")]).held]).toEqual(["K-5"]);
    expect([...judge(narrow, at, [quiet("aaaaaaaaaa"), quiet("cccccccccc", "low")]).held]).toEqual([]);
    const loudC = {
      ...quiet("cccccccccc", "critical"),
      state: "NEW",
      suppression: undefined,
      rule_id: "V-021",
      mode: "posture",
      facts: { check: "role_unused" },
    } as unknown as Finding;
    expect(passOffers(narrow, at, [loudC]).map((o) => o.finding.finding_id)).toEqual(["f/cccccccccc"]);
    const atCrit: FoldState = {
      ...narrow,
      pass_extensions: [ext(7, "cccccccccc"), ext(8, "cccccccccc", { severity: "critical" })],
    };
    expect(passOffers(atCrit, at, [loudC])).toEqual([]);
    const both: FoldState = {
      ...atCrit,
      exceptions: [view({ seq: 5, accept: CRIT, ceiling: 3, quiets: ["aaaaaaaaaa", "cccccccccc", "cccccccccc"] })],
    };
    expect([...judge(both, at, [quiet("aaaaaaaaaa"), quiet("cccccccccc", "critical")]).held]).toEqual([]);
  });

  // This test's subject changed: a basis cut at its list limit once let its counted, unnamed slots quiet whatever
  // matched, and then held the whole pass over any unnamed match. Now the named findings quiet, and only the counted,
  // unnamed matches stay loud and are offered.
  it("a basis over the list limit: counted, unnamed slots never quiet, and each unnamed match is offered", () => {
    const { s, at } = cleanState();
    const ids = Array.from({ length: MAX_QUIETS + 3 }, (_, n) => `n${String(n).padStart(9, "0")}`);
    const named = ids.slice(0, MAX_QUIETS);
    const state: FoldState = {
      ...s,
      exceptions: [view({ seq: 5, accept: CRIT, ceiling: ids.length, quiets: named })],
    };
    // Only the named findings on the board: within what the keepers saw by name, so nothing is held.
    expect([
      ...judge(
        state,
        at,
        named.map((id) => quiet(id)),
      ).held,
    ]).toEqual([]);
    // The three it counted but could not name match too: the named ones quiet, and those three stay loud.
    const all = judge(
      state,
      at,
      ids.map((id) => quiet(id)),
    );
    expect([...all.held]).toEqual([]);
    expect(all.newly_quieted).toEqual([]);
    expect(all.signals).toEqual([]);
    expect(all.named.get("K-5")).toEqual([...named].sort());
    expect(all.decisions[0]?.quieted).toEqual([...named].sort());
    // One unnamed match, with named findings gone to leave room under the count, stays loud by itself.
    const one = judge(state, at, [quiet(ids[MAX_QUIETS] as string)]);
    expect([...one.held]).toEqual([]);
    expect(one.named.get("K-5")).toEqual([...named].sort());
    expect(one.decisions[0]?.quieted).toEqual([]);
    // Past the ceiling the pass is held as any decision is, and all its findings are loud.
    expect([
      ...judge(
        state,
        at,
        [...ids, "zzzzzzzzzz"].map((id) => quiet(id)),
      ).held,
    ]).toEqual(["K-5"]);
    // On the loud board Needs you offers each unnamed match, and no named one.
    const loud = ids.map(
      (id) =>
        ({
          ...quiet(id),
          state: "NEW",
          suppression: undefined,
          rule_id: "V-021",
          mode: "posture",
          facts: { check: "role_unused" },
        }) as unknown as Finding,
    );
    expect(passOffers(state, at, loud).map((o) => o.finding.finding_id)).toEqual(
      ids.slice(MAX_QUIETS).map((id) => `f/${id}`),
    );
  });

  it("an allowlist change's extension fills no slot while its finding is absent; the signed slack still holds", () => {
    const { s, at } = cleanState();
    const extOf = (b: string, fingerprint = b) => ({
      seq: 7,
      target_seq: 3,
      target_kind: "policy.change" as const,
      finding: { id: bareId(b), fingerprint, ahash: "c".repeat(64), severity: "high" as const },
    });
    // One entry that reaches every bucket in the estate (as a prefix would).
    const reach =
      (estate: string[]) =>
      (v: PolicyValues): Finding[] =>
        estate.map((b) => finding(b, listedIn(v).has("a-bucket")));
    const tight = { [BUCKETS]: [bucketChange(3, "a-bucket", basis(1, [bareId("a-bucket")]))] };
    const extended: FoldState = { ...withChanges(s, at, tight), pass_extensions: [extOf("b-bucket")] };
    const present = effectiveQuiet({ state: extended, at, account: ACCOUNT, detect: reach(["a-bucket", "b-bucket"]) });
    expect(present.decisions[0]).toMatchObject({ held: false, ceiling: 2 });
    // b-bucket is gone and an unseen c-bucket matches: the extension's slot is not c's.
    const swapped = effectiveQuiet({ state: extended, at, account: ACCOUNT, detect: reach(["a-bucket", "c-bucket"]) });
    expect(swapped.decisions[0]).toMatchObject({ held: true, ceiling: 1 });
    expect(swapped.signals.map((x) => x.code)).toEqual(["DECISION_BLAST_EXCEEDED"]);
    const rekeyed: FoldState = { ...withChanges(s, at, tight), pass_extensions: [extOf("b-bucket", "fp-other")] };
    const other = effectiveQuiet({ state: rekeyed, at, account: ACCOUNT, detect: reach(["a-bucket", "b-bucket"]) });
    expect(other.decisions[0]).toMatchObject({ held: true, ceiling: 1 });
    // The warrant's slack (ceiling up to 2n+2) is the signed ceiling's: an unseen finding within it is quieted, listed.
    const slack = { [BUCKETS]: [bucketChange(3, "a-bucket", basis(2, [bareId("a-bucket")]))] };
    const wide = effectiveQuiet({
      state: withChanges(s, at, slack),
      at,
      account: ACCOUNT,
      detect: reach(["a-bucket", "c-bucket"]),
    });
    expect(wide.decisions[0]).toMatchObject({ held: false, newly: [idOf("c-bucket")] });
  });
});

// ---------------------------------------------------------------------------------------------------------------
// An allowlist change is drafted against what a run measured it would quiet; a held allowlist pass offers pass.extend
// for each finding it would quiet that its keepers never saw; a pass a genesis carried is never offered, only shown.

describe("measuring an asked allowlist change", () => {
  const add = (bucket: string) => ({ key: BUCKETS, op: "add", value: bucket });

  it("names an asked change by the hash both sides compute, and only a quieting change on a ceilinged row", () => {
    const { s, at } = cleanState();
    const state = withChanges(s, at, {});
    const ask = quietAsk(state, add("pub-a"));
    expect(ask).toMatchObject({ key: BUCKETS, change_sha256: measureKey(add("pub-a") as never), after: ["pub-a"] });
    expect(ask?.before_sha256).toBe(valueSha256([]));
    // Removing an entry is loud; a row with no ceiling, and a change the kernel refuses, are not measured.
    const listed = withChanges(s, at, { [BUCKETS]: [bucketChange(3, "pub-a", basis(1))] });
    expect(quietAsk(listed, { key: BUCKETS, op: "remove", value: "pub-a" })).toBeNull();
    expect(quietAsk(listed, add("pub-a"))).toBeNull();
    expect(quietAsk(state, { key: "rules.shadow_days", op: "set", value: 30 })).toBeNull();
    expect(quietAsk(state, { key: BUCKETS, op: "add", value: "Not A Bucket!" })).toBeNull();
    expect(quietAsk(state, "not a change")).toBeNull();
  });

  it("measures what each asked change would quiet in the run, against the fold's values; nothing when degraded", () => {
    const { s, at } = cleanState();
    const state = withChanges(s, at, { [BUCKETS]: [bucketChange(3, "pub-a", basis(1, [bareId("pub-a")]))] });
    const calls = { n: 0 };
    const detect = bucketsDetect(["pub-a", "pub-b", "pub-c"], calls);
    const asks = [quietAsk(state, add("pub-b")), quietAsk(state, add("pub-c"))].flatMap((a) => (a === null ? [] : [a]));
    const out = measureAsks(state, asks, detect);
    expect(out).toEqual([
      {
        change_sha256: asks[0]?.change_sha256,
        before_sha256: valueSha256(["pub-a"]),
        quiets: [bareId("pub-b")],
        quiets_total: 1,
      },
      {
        change_sha256: asks[1]?.change_sha256,
        before_sha256: valueSha256(["pub-a"]),
        quiets: [bareId("pub-c")],
        quiets_total: 1,
      },
    ]);
    // Once with the fold's values, once per change.
    expect(calls.n).toBe(3);
    expect(measureAsks({ ...state, degraded: "unread" } as unknown as FoldState, asks, detect)).toEqual([]);
    expect(measureAsks(state, [], detect)).toEqual([]);
  });

  it("puts on the board only held allowlist decisions, by record, marking one a genesis carried", () => {
    const outcome = (key: string, seq: number, quieted: string[], carried_seq?: number) =>
      ({
        key,
        seq,
        ...(carried_seq === undefined ? {} : { carried_seq }),
        held: true,
        ceiling: 1,
        quieted,
        newly: [],
      }) as never;
    expect(
      heldOnBoard([
        outcome(BUCKETS, 3, [idOf("pub-b"), idOf("pub-a")]),
        outcome(BUCKETS, 0, [idOf("pub-c")], 4),
        outcome("accept_class", 5, [idOf("pub-d")]),
      ]),
    ).toEqual([
      { key: BUCKETS, seq: 3, quieted: [bareId("pub-a"), bareId("pub-b")], quieted_total: 2 },
      { key: BUCKETS, seq: 0, carried: true, quieted: [bareId("pub-c")], quieted_total: 1 },
    ]);
  });
});

describe("a held allowlist pass meets a new matching resource", () => {
  const loud = (b: string): Finding => finding(b, false);
  const body = "b".repeat(64);
  // One native allowlist pass at record 3, signed against pub-a with ceiling 1; the run held it over pub-a and pub-b.
  function native() {
    const { s, at } = cleanState();
    const state: FoldState = {
      ...withChanges(s, at, { [BUCKETS]: [bucketChange(3, "pub-a", basis(1, [bareId("pub-a")]))] }),
      policy_by: { [BUCKETS]: [body] },
    };
    const held = [{ key: BUCKETS, seq: 3, quieted: [bareId("pub-a"), bareId("pub-b")], quieted_total: 2 }];
    return { state, at, held };
  }

  it("offers pass.extend for the finding its keepers never saw, and nothing the run did not measure", () => {
    const { state, at, held } = native();
    const offers = passOffers(state, at, [loud("pub-a"), loud("pub-b"), loud("pub-c")], held);
    expect(offers.map((o) => [o.kind, o.seq, o.body_sha256, o.key, o.finding.finding_id])).toEqual([
      ["policy.change", 3, body, BUCKETS, idOf("pub-b")],
    ]);
    // A finding about Warden itself is never offered: no signature lets it through.
    const self = { ...loud("pub-c"), mode: "meta", rule_id: "V-025" } as Finding;
    const withSelf = [
      { ...held[0], quieted: [...(held[0]?.quieted ?? []), bareId("pub-c")], quieted_total: 3 },
    ] as never;
    expect(passOffers(state, at, [loud("pub-b"), self], withSelf).map((o) => o.finding.finding_id)).toEqual([
      idOf("pub-b"),
    ]);
    // No board measurement, no offer: the console never guesses which finding an entry would quiet.
    expect(passOffers(state, at, [loud("pub-a"), loud("pub-b")])).toEqual([]);
    // A finding already quiet, and a fold detection does not read, offer nothing.
    expect(
      passOffers(
        state,
        at,
        [finding("pub-b", true)].map((f) => ({ ...f, state: "SUPPRESSED" }) as Finding),
        held,
      ),
    ).toEqual([]);
    expect(passOffers({ ...state, degraded: "unread" } as unknown as FoldState, at, [loud("pub-b")], held)).toEqual([]);
  });

  it("stops offering a finding once an extension binds it, and offers none for an ended pass", () => {
    const { state, at, held } = native();
    const extended: FoldState = {
      ...state,
      pass_extensions: [
        {
          seq: 9,
          target_seq: 3,
          target_kind: "policy.change",
          finding: { id: bareId("pub-b"), fingerprint: "pub-b", ahash: "c".repeat(64), severity: "high" },
        },
      ],
    };
    expect(passOffers(extended, at, [loud("pub-b")], held)).toEqual([]);
    const ended = {
      ...state,
      policy_changes: { [BUCKETS]: [bucketChange(3, "pub-a", basis(1, [bareId("pub-a")]), at - 1)] },
    };
    expect(passOffers(ended, at, [loud("pub-b")], held)).toEqual([]);
  });

  it("never offers a pass a genesis carried: it is shown as carried, with the findings it leaves loud", () => {
    const { s, at } = cleanState();
    const carried: ActiveChange = { ...bucketChange(0, "pub-a", basis(1, [bareId("pub-a")])), carried_seq: 3 };
    const state: FoldState = {
      ...withChanges(s, at, { [BUCKETS]: [carried] }),
      policy_by: { [BUCKETS]: [null] },
    };
    const held = [
      { key: BUCKETS, seq: 0, carried: true as const, quieted: [bareId("pub-a"), bareId("pub-b")], quieted_total: 2 },
    ];
    const board = [loud("pub-a"), loud("pub-b")];
    expect(passOffers(state, at, board, held)).toEqual([]);
    expect(carriedHeld(state, at, board, held)).toEqual([{ key: BUCKETS, finding_ids: [idOf("pub-b")] }]);
    // Nothing to show once the carried entry has ended, or for a native pass.
    const ended = { ...state, policy_changes: { [BUCKETS]: [{ ...carried, expires_ms: at - 1 }] } };
    expect(carriedHeld(ended, at, board, held)).toEqual([]);
    expect(carriedHeld(native().state, at, board, native().held)).toEqual([]);
  });

  it("a change signed against what a run measured quiets nothing the keeper did not see", () => {
    const { s, at } = cleanState();
    const before = withChanges(s, at, {});
    const ask = quietAsk(before, { key: BUCKETS, op: "add", value: "pub-a" });
    if (ask === null) throw new Error("not measurable");
    const [m] = measureAsks(before, [ask], bucketsDetect(["pub-a"]));
    // Signed at the least ceiling the form offers (what it quiets now), as the console drafts it by default.
    const signed = bucketChange(3, "pub-a", { ...basis(m?.quiets_total ?? 0, [...(m?.quiets ?? [])]) });
    const state = withChanges(s, at, { [BUCKETS]: [signed] });
    const same = effectiveQuiet({ state, at, account: ACCOUNT, detect: bucketsDetect(["pub-a"]) });
    expect(same.decisions[0]).toMatchObject({ held: false, quieted: [idOf("pub-a")], newly: [] });
    // A second listed resource appears that nobody measured: held, and both stay loud.
    const grown = (v: PolicyValues): Finding[] => {
      const listed = listedIn(v);
      return ["pub-a", "pub-a2"].map((b) => ({ ...finding(b, listed.has("pub-a")), fingerprint: b }));
    };
    const out = effectiveQuiet({ state, at, account: ACCOUNT, detect: grown });
    expect(out.decisions[0]).toMatchObject({ held: true });
    expect(bucketsOf(out.values)).toEqual([]);
  });
});
