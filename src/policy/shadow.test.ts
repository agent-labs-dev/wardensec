import { describe, expect, it } from "vitest";
import type { Finding, Suppression } from "../model/index.js";
import type { RuleStatusRecord } from "../model/manifest.js";
import {
  applyShadow,
  precisionOf,
  precisionProposals,
  precisionSignals,
  reviewMarks,
  ruleStatuses,
  ruleStatusRows,
} from "./shadow.js";

const NOW = "2026-09-24T06:00:00.000Z";
const DAY = 86_400_000;
const ago = (days: number): string => new Date(Date.parse(NOW) - days * DAY).toISOString();

const POLICY = { shadow_days: 7, precision_bar: 0.95, min_reviews: 3, overrides: {} };

function suppression(rule_id: string, reason: Suppression["reason"], created: string): Suppression {
  return {
    id: "S-0001",
    rule_id,
    fingerprint: "a".repeat(64),
    ahash_at_suppression: "b".repeat(64),
    reason,
    note: "n",
    owner: "o",
    created,
    expires: ago(-60),
    max_severity: "high",
  };
}

function record(
  status: "shadow" | "live",
  since: string,
  because: RuleStatusRecord["because"] = "introduced",
  measured_from?: string,
): RuleStatusRecord {
  return {
    status,
    since,
    because,
    ...(measured_from === undefined ? {} : { measured_from }),
    fired: 0,
    reviewed: 0,
    marked_false: 0,
    precision: null,
  };
}

const fp = (rule: string, days: number) => ({ rule_id: rule, reason: "false_positive" as const, created: ago(days) });
const ok = (rule: string, days: number) => ({ rule_id: rule, reason: "accepted_risk" as const, created: ago(days) });

describe("reviewMarks", () => {
  it("takes git suppressions inside the window by created, whatever their expiry, and nothing older", () => {
    const marks = reviewMarks(
      [
        suppression("V-017a", "false_positive", ago(3)),
        suppression("V-017a", "accepted_risk", ago(29)),
        suppression("V-041", "false_positive", ago(31)),
        suppression("V-041", "documented_exception", ago(-1)),
      ],
      NOW,
    );
    expect(marks.map((m) => `${m.rule_id}:${m.reason}`)).toEqual(["V-017a:false_positive", "V-017a:accepted_risk"]);
  });
});

describe("ruleStatuses", () => {
  it("a rule the install has never run enters shadow; one it remembers, and every rule on a bootstrap, is live", () => {
    const out = ruleStatuses({
      previous: undefined,
      bootstrap: false,
      rulesSeen: new Set(["V-041"]),
      evaluated: ["V-041", "V-017a"],
      exempt: new Set(),
      marks: [],
      policy: POLICY,
      now: NOW,
    });
    expect(out.statuses["V-041"]).toMatchObject({ status: "live", because: "seen" });
    expect(out.statuses["V-017a"]).toMatchObject({ status: "shadow", because: "introduced", since: NOW });
    const boot = ruleStatuses({ ...emptyInput(), bootstrap: true, rulesSeen: null, evaluated: ["V-017a"] });
    expect(boot.statuses["V-017a"]).toMatchObject({ status: "live", because: "bootstrap" });
  });

  it("promotes after the window when nothing reviewed was false, and holds while a false mark stands unmeasured", () => {
    const prev = { "V-017a": record("shadow", ago(7)) };
    const clean = ruleStatuses({ ...emptyInput(), previous: prev, evaluated: ["V-017a"] });
    expect(clean.statuses["V-017a"]).toMatchObject({ status: "live", because: "promoted", since: NOW });
    expect([...clean.promoted]).toEqual(["V-017a"]);
    const early = ruleStatuses({
      ...emptyInput(),
      previous: { "V-017a": record("shadow", ago(6)) },
      evaluated: ["V-017a"],
    });
    expect(early.statuses["V-017a"]).toMatchObject({ status: "shadow", since: ago(6) });
    const marked = ruleStatuses({
      ...emptyInput(),
      previous: prev,
      evaluated: ["V-017a"],
      marks: [{ rule_id: "V-017a", reason: "false_positive", created: ago(1) }],
    });
    expect(marked.statuses["V-017a"]).toMatchObject({ status: "shadow", reviewed: 1, marked_false: 1, precision: 0 });
    expect(marked.promoted.size).toBe(0);
  });

  it("promotes with false marks once enough was reviewed and the share that stood clears the bar", () => {
    const marks = [
      { rule_id: "V-017a", reason: "false_positive" as const, created: ago(1) },
      ...Array.from({ length: 19 }, (_, i) => ({
        rule_id: "V-017a",
        reason: "accepted_risk" as const,
        // All inside the window the ledger measures from (the record's since, eight days back).
        created: ago((i % 7) + 1),
      })),
    ];
    const out = ruleStatuses({
      ...emptyInput(),
      previous: { "V-017a": record("shadow", ago(8)) },
      evaluated: ["V-017a"],
      marks,
    });
    // Promoted, and measured afresh from today: the marks that earned it stay behind the new boundary.
    expect(out.statuses["V-017a"]).toMatchObject({
      status: "live",
      because: "promoted",
      measured_from: NOW,
      reviewed: 0,
      marked_false: 0,
      precision: null,
    });
  });

  // the engine measures and never demotes. This test held the demotion; it now holds that the rule stays live, is named
  // under the bar, and yields one proposal row of rule id and precision.
  it("keeps a posting rule under the bar live and names it, and never names a meta rule", () => {
    const marks = [
      { rule_id: "V-041", reason: "false_positive" as const, created: ago(1) },
      { rule_id: "V-041", reason: "false_positive" as const, created: ago(2) },
      { rule_id: "V-041", reason: "accepted_risk" as const, created: ago(3) },
      { rule_id: "V-025", reason: "false_positive" as const, created: ago(1) },
      { rule_id: "V-025", reason: "false_positive" as const, created: ago(2) },
      { rule_id: "V-025", reason: "false_positive" as const, created: ago(3) },
    ];
    const out = ruleStatuses({
      ...emptyInput(),
      previous: { "V-041": record("live", ago(40), "seen"), "V-025": record("live", ago(40), "seen") },
      evaluated: ["V-041", "V-025"],
      exempt: new Set(["V-025"]),
      marks,
    });
    expect(out.statuses["V-041"]).toMatchObject({ status: "live", because: "seen", since: ago(40), precision: 1 / 3 });
    expect([...out.demoted]).toEqual([]);
    expect([...out.low_precision]).toEqual(["V-041"]);
    expect(precisionProposals(out)).toEqual([{ rule_id: "V-041", precision: 1 / 3 }]);
    expect(out.statuses["V-025"]).toMatchObject({ status: "live", precision: 0 });
    // Two false marks alone are below min_reviews: not measured, nothing named.
    const two = ruleStatuses({
      ...emptyInput(),
      previous: { "V-041": record("live", ago(40), "seen") },
      evaluated: ["V-041"],
      marks: marks.slice(0, 2),
    });
    expect(two.statuses["V-041"]?.status).toBe("live");
    expect([...two.low_precision]).toEqual([]);
  });

  it("marks older than the day the ledger started measuring a rule do not count", () => {
    // The rule's defaults were triaged with four false_positive suppressions a week before the ledger existed; it
    // is measured from the day it went live here, so those marks demote nothing.
    const marks = [fp("V-001", 8), fp("V-001", 9), fp("V-001", 10), fp("V-001", 11)];
    const out = ruleStatuses({
      ...emptyInput(),
      previous: { "V-001": record("live", ago(1), "seen", ago(1)) },
      evaluated: ["V-001"],
      marks,
    });
    expect(out.statuses["V-001"]).toMatchObject({ status: "live", reviewed: 0, marked_false: 0, precision: null });
    // A record written before the field measures from its since.
    const legacy = ruleStatuses({
      ...emptyInput(),
      previous: { "V-001": record("live", ago(1), "seen") },
      evaluated: ["V-001"],
      marks,
    });
    expect(legacy.statuses["V-001"]).toMatchObject({ status: "live", reviewed: 0, measured_from: ago(1) });
    // Marks after that day count as before.
    const fresh = ruleStatuses({
      ...emptyInput(),
      previous: { "V-001": record("live", ago(40), "seen", ago(40)) },
      evaluated: ["V-001"],
      marks,
    });
    expect(fresh.statuses["V-001"]).toMatchObject({ status: "live", because: "seen", reviewed: 4, marked_false: 4 });
    expect([...fresh.low_precision]).toEqual(["V-001"]);
  });

  // a rule an earlier release demoted on its own measure returns to live on the first run, whatever its measure; this
  // test held that it waited until the measure cleared.
  it("a rule an earlier release demoted comes back on the first run, measured afresh from that day", () => {
    const marks = [fp("V-041", 2), fp("V-041", 2), fp("V-041", 2)];
    const demoted = { "V-041": record("shadow", ago(1), "demoted", ago(40)) };
    const back = ruleStatuses({ ...emptyInput(), previous: demoted, evaluated: ["V-041"], marks });
    expect(back.statuses["V-041"]).toMatchObject({
      status: "live",
      because: "promoted",
      since: NOW,
      measured_from: NOW,
    });
    expect([...back.promoted]).toEqual(["V-041"]);
    expect([...back.low_precision]).toEqual([]);
  });

  it("marks are compared as instants, whatever the timestamp's precision", () => {
    const out = ruleStatuses({
      ...emptyInput(),
      previous: { "V-041": record("live", ago(40), "seen", "2026-09-20T06:00:00.500Z") },
      evaluated: ["V-041"],
      marks: [
        { rule_id: "V-041", reason: "false_positive", created: "2026-09-20T06:00:00Z" },
        { rule_id: "V-041", reason: "false_positive", created: "2026-09-20T06:00:01Z" },
        { rule_id: "V-041", reason: "false_positive", created: "2026-09-21T06:00:00Z" },
      ],
    });
    // The first mark is half a second before the boundary and does not count; two marks are under min_reviews.
    expect(out.statuses["V-041"]).toMatchObject({ status: "live", reviewed: 2, marked_false: 2 });
  });

  it("a pin newly applied to a live rule renews its boundary; a pin that stays keeps it; a promotion counts from today", () => {
    const marks = [fp("V-041", 5), fp("V-041", 5), fp("V-041", 5)];
    const pinned = ruleStatuses({
      ...emptyInput(),
      previous: { "V-041": record("live", ago(40), "seen", ago(40)) },
      evaluated: ["V-041"],
      marks,
      policy: { ...POLICY, overrides: { "V-041": "live" } },
    });
    expect(pinned.statuses["V-041"]).toMatchObject({ because: "policy", measured_from: NOW, reviewed: 0 });
    const kept = ruleStatuses({
      ...emptyInput(),
      previous: { "V-041": record("live", ago(10), "policy", ago(10)) },
      evaluated: ["V-041"],
      marks,
      policy: { ...POLICY, overrides: { "V-041": "live" } },
    });
    expect(kept.statuses["V-041"]).toMatchObject({ because: "policy", measured_from: ago(10), reviewed: 3 });
    // Unpinned after that, the old marks stay behind the boundary the pin set.
    const released = ruleStatuses({
      ...emptyInput(),
      previous: { "V-041": record("live", ago(10), "policy", ago(1)) },
      evaluated: ["V-041"],
      marks,
    });
    expect(released.statuses["V-041"]).toMatchObject({ status: "live", reviewed: 0 });
    const promotedRun = ruleStatuses({
      ...emptyInput(),
      previous: { "V-017a": record("shadow", ago(8), "introduced", ago(8)) },
      evaluated: ["V-017a"],
      marks: [ok("V-017a", 3), ok("V-017a", 2)],
    });
    expect(promotedRun.statuses["V-017a"]).toMatchObject({ because: "promoted", measured_from: NOW, reviewed: 0 });
  });

  it("a policy pin wins over the ledger either way and keeps its own since", () => {
    const out = ruleStatuses({
      ...emptyInput(),
      previous: { "V-017a": record("shadow", ago(30)), "V-041": record("live", ago(30), "seen") },
      evaluated: ["V-017a", "V-041"],
      policy: { ...POLICY, overrides: { "V-017a": "shadow", "V-041": "shadow" } },
    });
    expect(out.statuses["V-017a"]).toMatchObject({ status: "shadow", because: "policy", since: ago(30) });
    expect(out.statuses["V-041"]).toMatchObject({ status: "shadow", because: "policy", since: NOW });
    expect(out.promoted.size + out.demoted.size).toBe(0);
  });

  it("a pin to live on a rule that was in shadow promotes it, so its standing rows are told", () => {
    const out = ruleStatuses({
      ...emptyInput(),
      previous: { "V-017a": record("shadow", ago(2)) },
      evaluated: ["V-017a"],
      policy: { ...POLICY, overrides: { "V-017a": "live" } },
    });
    expect(out.statuses["V-017a"]).toMatchObject({ status: "live", because: "policy", since: NOW });
    expect([...out.promoted]).toEqual(["V-017a"]);
  });

  // The catalogue the install already ran under decides "introduced", never which rules an earlier run evaluated.
  const CATALOGUE = new Set(["V-014", "V-051", "V-099"]);
  const SHIPPED = new Set(["V-014", "V-051"]);

  it("a rule the pack this install ran under shipped is live however late a run first evaluates it", () => {
    const out = ruleStatuses({
      ...emptyInput(),
      rulesSeen: new Set(["V-002"]),
      evaluated: ["V-014", "V-051", "P-001"],
      catalogue: { ids: CATALOGUE, ranUnder: new Set(CATALOGUE) },
    });
    expect(out.statuses["V-051"]).toMatchObject({ status: "live", because: "seen" });
    expect(out.statuses["V-014"]).toMatchObject({ status: "live", because: "seen" });
    // A rule outside the catalogue (an adopted pack's) is still new to the install when nothing here ran it.
    expect(out.statuses["P-001"]).toMatchObject({ status: "shadow", because: "introduced" });
  });

  it("after an upgrade a rule the earlier pack lacked shadows from that run, evaluated or not, then promotes", () => {
    const upgrade = ruleStatuses({
      ...emptyInput(),
      evaluated: ["V-051"],
      catalogue: { ids: CATALOGUE, ranUnder: SHIPPED },
    });
    expect(upgrade.statuses["V-051"]).toMatchObject({ status: "live", because: "seen" });
    expect(upgrade.statuses["V-099"]).toMatchObject({ status: "shadow", because: "introduced", since: NOW });
    expect(upgrade.statuses["V-014"]).toBeUndefined();
    const held = ruleStatuses({
      ...emptyInput(),
      previous: { "V-099": record("shadow", ago(6)) },
      evaluated: ["V-099"],
      catalogue: { ids: CATALOGUE, ranUnder: CATALOGUE },
    });
    expect(held.statuses["V-099"]).toMatchObject({ status: "shadow", because: "introduced" });
    const after = ruleStatuses({
      ...emptyInput(),
      previous: { "V-099": record("shadow", ago(7)) },
      evaluated: ["V-099"],
      catalogue: { ids: CATALOGUE, ranUnder: CATALOGUE },
    });
    expect(after.statuses["V-099"]).toMatchObject({ status: "live", because: "promoted" });
  });

  it("a fresh install's first run on either chain shadows nothing", () => {
    const boot = ruleStatuses({
      ...emptyInput(),
      bootstrap: true,
      rulesSeen: null,
      evaluated: ["V-099"],
      catalogue: { ids: CATALOGUE, ranUnder: null },
    });
    expect(Object.values(boot.statuses).map((s) => s.status)).toEqual(["live"]);
    const change = ruleStatuses({
      ...emptyInput(),
      bootstrap: true,
      rulesSeen: null,
      evaluated: [],
      catalogue: { ids: CATALOGUE, ranUnder: CATALOGUE },
    });
    expect(change.statuses).toEqual({});
  });

  it("a meta rule and an operator's pin win over a rule new to the pack", () => {
    const out = ruleStatuses({
      ...emptyInput(),
      evaluated: ["V-099", "V-100"],
      exempt: new Set(["V-100"]),
      policy: { ...POLICY, overrides: { "V-099": "live" as const } },
      catalogue: { ids: new Set(["V-099", "V-100"]), ranUnder: new Set<string>() },
    });
    expect(out.statuses["V-099"]).toMatchObject({ status: "live", because: "policy" });
    expect(out.statuses["V-100"]).toMatchObject({ status: "live", because: "seen" });
  });

  it("a change check follows the full run's record of a rule it holds none of, so both chains agree", () => {
    const out = ruleStatuses({
      ...emptyInput(),
      evaluated: ["V-051", "V-099", "V-014"],
      catalogue: { ids: CATALOGUE, ranUnder: CATALOGUE },
      peer: {
        "V-051": record("live", ago(1), "bootstrap"),
        "V-099": record("shadow", ago(3), "introduced", ago(3)),
        "V-014": record("shadow", ago(9), "demoted"),
      },
    });
    expect(out.statuses["V-051"]).toMatchObject({ status: "live" });
    expect(out.statuses["V-099"]).toMatchObject({ status: "shadow", because: "introduced", since: ago(3) });
    // A shadow nothing signed is not followed: the engine never demotes.
    expect(out.statuses["V-014"]).toMatchObject({ status: "live" });
    // The full run's chain promoting a rule promotes it here on the next change check.
    const next = ruleStatuses({
      ...emptyInput(),
      previous: { "V-099": record("shadow", ago(3)) },
      evaluated: ["V-099"],
      catalogue: { ids: CATALOGUE, ranUnder: CATALOGUE },
      peer: { "V-099": record("live", NOW, "promoted") },
    });
    expect(next.statuses["V-099"]).toMatchObject({ status: "live", because: "promoted" });
    expect([...next.promoted]).toEqual(["V-099"]);
  });

  it("a rule an earlier build shadowed although the first pack shipped it goes live, its standing rows told", () => {
    const out = ruleStatuses({
      ...emptyInput(),
      previous: { "V-051": record("shadow", ago(2)), "V-099": record("shadow", ago(2)) },
      evaluated: ["V-051", "V-099"],
      marks: [fp("V-051", 1)],
      catalogue: { ids: CATALOGUE, ranUnder: CATALOGUE, first: SHIPPED },
    });
    expect(out.statuses["V-051"]).toMatchObject({ status: "live", because: "seen", since: NOW });
    expect([...out.promoted]).toEqual(["V-051"]);
    // A rule a later pack added keeps its shadow.
    expect(out.statuses["V-099"]).toMatchObject({ status: "shadow", because: "introduced" });
  });

  it("a change check keeps a rule in shadow while the full run's chain holds it there", () => {
    const out = ruleStatuses({
      ...emptyInput(),
      previous: { "V-099": record("shadow", ago(8)) },
      evaluated: ["V-099"],
      catalogue: { ids: CATALOGUE, ranUnder: CATALOGUE },
      peer: { "V-099": record("shadow", ago(6), "introduced", ago(6)) },
    });
    expect(out.statuses["V-099"]).toMatchObject({ status: "shadow" });
    expect(out.promoted.size).toBe(0);
  });

  it("remembers a rule the previous manifest held even when this run did not evaluate it", () => {
    const out = ruleStatuses({ ...emptyInput(), previous: { "V-017a": record("shadow", ago(2)) }, evaluated: [] });
    expect(Object.keys(out.statuses)).toEqual(["V-017a"]);
  });
});

function emptyInput() {
  return {
    previous: undefined,
    bootstrap: false,
    rulesSeen: new Set<string>(),
    evaluated: [] as string[],
    exempt: new Set<string>(),
    marks: [],
    policy: POLICY,
    now: NOW,
  };
}

function finding(rule_id: string, state: Finding["state"], extra: Partial<Finding> = {}): Finding {
  return {
    finding_id: "f/0000000000",
    fingerprint: "c".repeat(64),
    rule_id,
    rule_version: "1.0",
    title: "t",
    mode: "state",
    pack: "core",
    severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
    state,
    first_seen: NOW,
    last_seen: NOW,
    age_days: 0,
    account: "123456789012",
    resources: [],
    evidence: [],
    facts: {},
    attack: { attck: [], sources: [] },
    exposure: { internet: false, external_principal: false },
    remediation_template: "R-01",
    ...extra,
  } as Finding;
}

describe("applyShadow", () => {
  it("a shadow rule's open rows become SHADOW, its RESOLVED rows are dropped, everything else stands; fired is counted", () => {
    const statuses = { "V-017a": record("shadow", NOW), "V-041": record("live", NOW, "seen") };
    const out = applyShadow(
      [
        finding("V-017a", "NEW"),
        finding("V-017a", "CHANGED", {
          change: [{ path: "a", from_hash: "1", to_hash: "2" }],
          change_elided: 4,
        } as Partial<Finding>),
        finding("V-017a", "RESOLVED", { resolved_at: NOW }),
        finding("V-017a", "SUPPRESSED", { suppression: { id: "S-0001", expires: NOW } }),
        finding("V-017a", "UNOBSERVED"),
        finding("V-041", "NEW"),
      ],
      statuses,
      new Set(),
    );
    expect(out.map((f) => `${f.rule_id}:${f.state}`)).toEqual([
      "V-017a:SHADOW",
      "V-017a:SHADOW",
      "V-017a:SUPPRESSED",
      "V-017a:UNOBSERVED",
      "V-041:NEW",
    ]);
    expect(out.every((f) => f.change === undefined && f.change_elided === undefined)).toBe(true);
    expect(statuses["V-017a"]?.fired).toBe(2);
    expect(statuses["V-041"]?.fired).toBe(1);
  });

  it("a rule promoted today re-enters its standing rows as NEW and drops what resolved while it was in shadow", () => {
    const statuses = { "V-017a": record("live", NOW, "promoted") };
    const out = applyShadow(
      [finding("V-017a", "PERSISTING"), finding("V-017a", "NEW"), finding("V-017a", "RESOLVED", { resolved_at: NOW })],
      statuses,
      new Set(["V-017a"]),
    );
    expect(out.map((f) => f.state)).toEqual(["NEW", "NEW"]);
  });
});

describe("rows and precision", () => {
  it("precision is the share of reviewed rows that stood, or null with nothing reviewed", () => {
    expect(precisionOf(0, 0)).toBeNull();
    expect(precisionOf(4, 1)).toBe(0.75);
  });

  it("rows carry what changed today", () => {
    const rows = ruleStatusRows(
      {
        statuses: { "V-041": record("live", NOW, "promoted"), "V-017a": record("shadow", NOW) },
        promoted: new Set(["V-041"]),
        demoted: new Set(),
        low_precision: new Set(),
      },
      7,
    );
    expect(rows.map((r) => `${r.rule_id}:${r.status}:${r.changed ?? "-"}:${r.shadow_days}`)).toEqual([
      "V-017a:shadow:-:7",
      "V-041:live:promoted:7",
    ]);
  });
});

describe("the engine measures and never demotes", () => {
  const marks = [fp("V-041", 1), fp("V-041", 2), ok("V-041", 3), fp("V-008", 1), fp("V-008", 2), fp("V-008", 3)];
  const previous = {
    "V-041": record("live", ago(40), "seen"),
    "V-008": record("shadow", ago(2), "introduced"),
    "V-025": record("live", ago(40), "seen"),
    "V-012": record("live", ago(40), "seen"),
  };

  it("never moves a live rule to shadow, whatever its marks", () => {
    for (let n = 0; n < 20; n += 1) {
      const all = Array.from({ length: n }, (_, i) => fp("V-041", (i % 29) + 1));
      const out = ruleStatuses({
        ...emptyInput(),
        previous: { "V-041": record("live", ago(40), "seen") },
        evaluated: ["V-041"],
        marks: all,
      });
      expect(out.statuses["V-041"]?.status).toBe("live");
      expect(out.demoted.size).toBe(0);
    }
  });

  it("raises RULE_PRECISION_LOW before detection for a live rule under the bar, with numbers only", () => {
    const signals = precisionSignals(
      {
        previous,
        exempt: new Set(["V-025"]),
        marks: [...marks, fp("V-025", 1), fp("V-025", 2), fp("V-025", 3)],
        policy: { ...POLICY, overrides: { "V-012": "live" } },
        now: NOW,
      },
      "123456789012" as never,
    );
    expect(signals).toEqual([
      {
        code: "RULE_PRECISION_LOW",
        account: "123456789012",
        subject: "V-041",
        facts: { precision_permille: 333, reviewed: 3, marked_false: 2 },
      },
    ]);
  });

  it("names nothing at or over the bar, nothing unmeasured, nothing in shadow and nothing pinned", () => {
    const clean = [fp("V-041", 1), ...Array.from({ length: 19 }, () => ok("V-041", 1))];
    expect(
      precisionSignals({ previous, exempt: new Set(), marks: clean, policy: POLICY, now: NOW }, "1" as never),
    ).toEqual([]);
    expect(
      precisionSignals(
        { previous, exempt: new Set(), marks, policy: { ...POLICY, overrides: { "V-041": "live" } }, now: NOW },
        "1" as never,
      ),
    ).toEqual([]);
    expect(
      precisionSignals({ previous: undefined, exempt: new Set(), marks, policy: POLICY, now: NOW }, "1" as never),
    ).toEqual([]);
  });

  it("a proposal row carries the rule id and the measured precision and nothing else", () => {
    const out = ruleStatuses({ ...emptyInput(), previous, evaluated: Object.keys(previous), marks });
    for (const row of precisionProposals(out)) expect(Object.keys(row).sort()).toEqual(["precision", "rule_id"]);
  });
});
