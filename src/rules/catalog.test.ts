import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { EVENT_FAMILIES, EventFamily, type Finding } from "../model/index.js";
import {
  catalogEntry,
  catalogMismatches,
  docBlock,
  eventWatchGaps,
  GEN_BEGIN,
  GEN_END,
  loadCatalog,
  PHASE1_RULE_IDS,
  parseCatalog,
  parseCheckIds,
  phaseIds,
  placementCheck,
  placementText,
  renderCatalogMd,
  renderPlacementBlock,
  sentenceProblems,
  techniquesOf,
} from "./catalog.js";
import { buildRuleCtx, type RuleCtxData } from "./ctx.js";
import { runEngine } from "./engine.js";
import { loadRuleFixture } from "./fixtures.js";
import { RULES } from "./index.js";
import type { Rule } from "./types.js";

const catalog = loadCatalog();

describe("rules/catalog.yaml", () => {
  it("loads, and every implemented rule agrees with its row (compile-time test)", () => {
    expect(catalog.rules.length).toBeGreaterThanOrEqual(30);
    for (const rule of RULES) expect(catalogMismatches(rule, catalogEntry(catalog, rule.id))).toEqual([]);
    expect(catalogMismatches(RULES[0] as (typeof RULES)[0], undefined)).toEqual(["not in catalog"]);
  });

  it("publishes rule thresholds from the registered code and names the scope of the selected claims", () => {
    const fields = [
      ["V-004", "burst_window_seconds", "60 seconds", "more than one known or possible owner"],
      ["V-020a", "signup_min", "10 count", "per account and source network"],
      ["V-027", "delete_burst_sensitive", "100 objects", "successful bucket and object calls"],
      ["V-028", "long_session_seconds", "28800 seconds", "administrator permission set"],
    ] as const;
    const md = renderCatalogMd(catalog, RULES);
    for (const [id, key, display, scope] of fields) {
      const rule = RULES.find((r) => r.id === id);
      const entry = catalogEntry(catalog, id);
      expect(entry?.thresholds[key]?.value, id).toBe(rule?.thresholds?.[key]);
      expect(rule?.thresholds?.[key], id).toBeGreaterThan(0);
      expect(md, id).toContain(display);
      expect(JSON.stringify(entry), id).toContain(scope);
    }
    const host = catalogEntry(catalog, "V-032");
    expect(host?.what).toContain("user data");
    expect(host?.severity.critical).toContain("verified as root or outside your organization");
    expect(host?.actors).toContain("service-linked roles");
    const key = catalogEntry(catalog, "V-004");
    const rule = RULES.find((r) => r.id === "V-004");
    if (key === undefined || rule === undefined) throw new Error("Missing access-key rule");
    expect(catalogMismatches({ ...rule, thresholds: { ...rule.thresholds, burst_window_seconds: 61 } }, key)).toEqual([
      "thresholds",
    ]);
  });

  it("stars exactly the phase-1 rule set", () => {
    expect([...phaseIds(catalog, 1)].sort()).toEqual([...PHASE1_RULE_IDS].sort());
    expect(phaseIds(catalog, "pack")).toEqual(["V-005", "V-007", "V-020a"]);
  });

  it("rejects duplicate ids, inverted bands and notes on uncited sources", () => {
    const row = `  - id: V-099\n    title: T\n    what: "Checks a thing."\n    pack: core\n    phase: 2\n    mode: [state]\n    band: [high, high]\n    sources: [aws ID-01]\n    remediation: R-01\n`;
    expect(() => parseCatalog(`version: 1\nrules:\n${row}${row}`)).toThrow(/duplicate/);
    expect(() => parseCatalog(`version: 1\nrules:\n${row.replace("[high, high]", "[critical, low]")}`)).toThrow(
      /ceiling/,
    );
    expect(() => parseCatalog(`version: 1\nrules:\n${row}    source_notes: { aws ID-02: slice }\n`)).toThrow(/uncited/);
    expect(() => parseCatalog(`version: 1\nrules:\n${row.replace("aws ID-01", "INC-01")}`)).toThrow();
  });

  it("covers the event family table exactly with the phase-1 eventWatch union, and names what a partial registry misses", () => {
    expect(eventWatchGaps(RULES)).toEqual({ missing: [], extra: [] });
    const withoutTamper = RULES.filter((r) => r.id !== "V-002");
    // GuardDuty's CreateFilter and UpdateFilter are names alert_cut shares (Inspector's), which V-024 watches.
    // DisableKey and ScheduleKeyDeletion are watched by V-006 as well.
    const shared = new Set<string>([
      ...EVENT_FAMILIES.alert_cut,
      ...(RULES.find((r) => r.id === "V-006")?.eventWatch ?? []),
    ]);
    expect(eventWatchGaps(withoutTamper).missing).toEqual(
      [...EVENT_FAMILIES.tamper].filter((n) => !shared.has(n)).sort(),
    );
    expect(eventWatchGaps(withoutTamper).extra).toEqual([]);
  });

  it("declares an owner list for every event family, naming catalog rules only", () => {
    const owners = catalog.event_families;
    expect(owners).toBeDefined();
    expect(Object.keys(owners ?? {}).sort()).toEqual([...EventFamily.options].sort());
    const ids = new Set(catalog.rules.map((r) => r.id));
    for (const list of Object.values(owners ?? {})) for (const id of list) expect(ids.has(id)).toBe(true);
    expect(owners?.write_sample).toEqual([]);
    expect(owners?.tamper).toEqual(["V-002", "V-006"]);
    expect(owners?.key).toEqual(["V-003", "V-004"]);
  });

  it("holds every registered rule's eventWatch to families it owns, keyed by family", () => {
    expect(eventWatchGaps(RULES, catalog)).toEqual({ missing: [], extra: [] });
    // A rule watching a name of a family it does not own is reported, even when the name is in the table.
    const stray = RULES.map((r) =>
      r.id === "V-004" ? { ...r, eventWatch: [...(r.eventWatch ?? []), "StopLogging"] } : r,
    );
    expect(eventWatchGaps(stray, catalog).extra).toEqual(["V-004: StopLogging"]);
    // A shared name is allowed to the owner of either family that holds it.
    const shared = RULES.map((r) =>
      r.id === "V-002" ? { ...r, eventWatch: [...(r.eventWatch ?? []), "CreateFilter"] } : r,
    );
    expect(eventWatchGaps(shared, catalog).extra).toEqual([]);
    // A family whose owners are all registered must be covered whole, even outside phase 1.
    const cognitoShort = RULES.map((r) =>
      r.id === "V-020a" ? { ...r, eventWatch: (r.eventWatch ?? []).filter((n) => n !== "SignUp") } : r,
    );
    expect(eventWatchGaps(cognitoShort, catalog).missing).toEqual(["SignUp"]);
    // A family nobody owns yet is not counted missing; one whose owner is registered is (alert_cut, V-024).
    expect(eventWatchGaps(RULES, catalog).missing).not.toContain("DeleteConfigRule");
    const alertCutShort = RULES.map((r) =>
      r.id === "V-024" ? { ...r, eventWatch: (r.eventWatch ?? []).filter((n) => n !== "DeleteConfigRule") } : r,
    );
    expect(eventWatchGaps(alertCutShort, catalog).missing).toEqual(["DeleteConfigRule"]);
  });

  it("refuses an owner list with an unknown family, an unknown rule, or a family left out", () => {
    const row = `  - id: V-099\n    title: T\n    what: "Checks a thing."\n    pack: core\n    phase: 2\n    mode: [state]\n    band: [high, high]\n    sources: [aws ID-01]\n    remediation: R-01\n`;
    const all = (extra: string) =>
      `version: 1\nrules:\n${row}event_families:\n${EventFamily.options.map((f) => `  ${f}: []`).join("\n")}\n${extra}`;
    expect(() => parseCatalog(all(""))).not.toThrow();
    expect(() => parseCatalog(all("  secrets: []\n"))).toThrow();
    expect(() => parseCatalog(all("").replace("  tamper: []", "  tamper: [V-098]"))).toThrow(/not in the catalog/);
    expect(() => parseCatalog(all("").replace("  tamper: []\n", ""))).toThrow();
    expect(() => parseCatalog(all("").replace("  write_sample: []", "  write_sample: [V-099]"))).toThrow(/no names/);
    expect(() => parseCatalog(all("").replace("  tamper: []", "  tamper: [V-099, V-099]"))).toThrow(/twice/);
  });
});

describe("gen-catalog rendering", () => {
  it("parses the check-id notation the placement block uses", () => {
    const ids = parseCheckIds(
      "ID-01/02/03; LG-01..07; DT-01 (slice)/04, DT-05; K8-10 (slice); NW-03 (slice)/05 (slice)",
    );
    expect([...ids].sort()).toEqual([
      "DT-01",
      "DT-04",
      "DT-05",
      "ID-01",
      "ID-02",
      "ID-03",
      "K8-10",
      "LG-01",
      "LG-02",
      "LG-03",
      "LG-04",
      "LG-05",
      "LG-06",
      "LG-07",
      "NW-03",
      "NW-05",
    ]);
  });

  it("renders the placement block from sources[] with ranges, slash lists and notes", () => {
    const block = renderPlacementBlock(catalog);
    expect(block).toMatch(/^Phase 1 \([0-9]+\): ID-01\/02/);
    // A family with a noted member renders as a slash list (LG-08 is V-019a's slice); one without still as a range.
    expect(block).toContain("LG-01/02/03/04/05/06/07/08 (slice)");
    expect(block).toContain("CP-01..04");
    expect(block).toContain("DT-01 (slice)");
    expect(block).toContain("Crypto-signing pack (");
    expect(block).toContain("Phase 2 (");
    expect(parseCheckIds(block).has("K8-13")).toBe(true);
  });

  it("diffs the doc block and names what no rule cites", () => {
    const placed = JSON.parse(readFileSync(new URL("../../data/rules/check-placement.json", import.meta.url), "utf8"));
    const doc = `${GEN_BEGIN}\n${placementText(placed)}\n${GEN_END}`;
    const check = placementCheck(doc, catalog);
    expect(check.doc_block).not.toBeNull();
    expect(typeof check.matches).toBe("boolean");
    expect(check.uncited).toEqual([]);
    expect(check.unplaced).toEqual([]);
    expect(docBlock("no markers")).toBeNull();
    const synthetic = placementCheck(
      `<!-- gen-catalog:begin -->\n${check.rendered}\n<!-- gen-catalog:end -->`,
      catalog,
    );
    expect(synthetic.matches).toBe(true);
    expect(synthetic.uncited).toEqual([]);
    expect(synthetic.unplaced).toEqual([]);
  });

  it("renders CATALOG.md with a row per rule and public standard references only", () => {
    const md = renderCatalogMd(catalog, RULES);
    for (const r of catalog.rules) expect(md).toContain(`| ${r.id} |`);
    expect(md).toContain("CIS 1.15");
    expect(md).toContain("attck T1552.001");
    expect(md).not.toMatch(/\baws [A-Z][A-Z0-9]-[0-9]{2}\b/);
    expect(md).not.toMatch(/\|[^|\n]*\b[HG][0-9]+\b[^|\n]*\| R-[0-9]+ \|/);
    expect(md).not.toContain("External catalog coverage");
    expect(md).not.toMatch(/\| no \|$/m);
  });

  // the words the Rules page shows come from the catalogue, never typed on the page.
  it("gives every rule one plain sentence, and every check a registered rule declares its own", () => {
    for (const r of catalog.rules) expect(sentenceProblems(r.what), r.id).toEqual([]);
    for (const rule of RULES) {
      const entry = catalogEntry(catalog, rule.id);
      const declared = (rule.checks ?? []).map((c) => c.id);
      expect(Object.keys(entry?.checks ?? {}), rule.id).toEqual(declared);
      for (const id of declared) expect(sentenceProblems(entry?.checks[id] ?? ""), `${rule.id} ${id}`).toEqual([]);
    }
    // A planned rule has no code to declare checks, so the catalogue names none for it.
    const registered = new Set<string>(RULES.map((r) => r.id));
    for (const r of catalog.rules) if (!registered.has(r.id)) expect(r.checks, r.id).toEqual({});
  });

  it("names a check the registry does not declare, or misses one it does, as a mismatch", () => {
    const rule = RULES.find((r) => (r.checks?.length ?? 0) > 1) as (typeof RULES)[0];
    const entry = catalogEntry(catalog, rule.id) as NonNullable<ReturnType<typeof catalogEntry>>;
    const [first, ...rest] = Object.keys(entry.checks);
    const dropped = Object.fromEntries(rest.map((k) => [k, entry.checks[k] as string]));
    expect(catalogMismatches(rule, { ...entry, checks: dropped })).toEqual(["checks"]);
    expect(catalogMismatches(rule, { ...entry, checks: { ...entry.checks, extra_check: "Checks a thing." } })).toEqual([
      "checks",
    ]);
    expect(first).toBeDefined();
  });

  it("refuses a rule without a sentence and a sentence that is not one plain sentence", () => {
    const row = `  - id: V-099\n    title: T\n    pack: core\n    phase: 2\n    mode: [state]\n    band: [high, high]\n    sources: [aws ID-01]\n    remediation: R-01\n`;
    expect(() => parseCatalog(`version: 1\nrules:\n${row}`)).toThrow(/what/);
    const withWhat = (what: string) => `version: 1\nrules:\n${row}    what: ${JSON.stringify(what)}\n`;
    expect(parseCatalog(withWhat("Checks that a thing is set.")).rules[0]?.what).toBe("Checks that a thing is set.");
    for (const bad of [
      "checks a thing.",
      "Checks a thing",
      "Checks a thing. Then another.",
      "Checks a thing,\nacross lines.",
      "Checks `code` spans.",
      "Checks a | pipe.",
      `Checks ${"a very long ".repeat(20)}thing.`,
    ]) {
      expect(sentenceProblems(bad), bad).not.toEqual([]);
      expect(() => parseCatalog(withWhat(bad)), bad).toThrow();
    }
    expect(() =>
      parseCatalog(`${withWhat("Checks a thing.")}    checks:\n      Bad-Id: "Checks a thing."\n`),
    ).toThrow();
  });

  it("derives techniques from the ATT&CK sources, never typed", () => {
    expect(
      techniquesOf({ sources: ["aws ID-04", "attck T1136.003", "attck T1098", "CIS 1.12", "attck T1098"] }),
    ).toEqual(["T1098", "T1136.003"]);
    const v004 = catalogEntry(catalog, "V-004");
    expect(v004 && techniquesOf(v004)).toEqual(["T1098.001"]);
    expect(techniquesOf({ sources: ["aws LG-01"] })).toEqual([]);
  });

  it("renders each rule's sentence into CATALOG.md", () => {
    const md = renderCatalogMd(catalog, RULES);
    for (const r of catalog.rules) expect(md).toContain(`| ${r.what} |`);
    expect(md).toContain("| What it checks |");
  });
});

// A finding that rests on calls, Kubernetes audit rows or GuardDuty findings says when the latest of them was made
// (facts.last_call_at); the engine calls it history by that time (engine.ts historyOf). Held here per check, by what
// the check reads, so a rule that starts reading calls cannot leave the fact out. A state or diff check that needs a
// call family only to vouch for an absence (no call seen) files a posture row, which has no call to time; GuardDuty's
// findings are read as state and carry their own last activity.
const readsCalls = (need: string): boolean => need.startsWith("ev:") || need.startsWith("eksaudit.");
const readsGuardDuty = (need: string): boolean => need === "guardduty.finding";

function restsOnCalls(mode: string, needs: readonly string[]): boolean {
  return ((mode === "log" || mode === "behavioral") && needs.some(readsCalls)) || needs.some(readsGuardDuty);
}

function callChecks(rule: Rule): ReadonlySet<string> | "all" | null {
  if (rule.checks === undefined) return rule.mode.some((m) => restsOnCalls(m, rule.needs)) ? "all" : null;
  const ids = rule.checks.filter((c) => restsOnCalls(c.mode, [...c.needs, ...(c.optional ?? [])])).map((c) => c.id);
  return ids.length === 0 ? null : new Set(ids);
}

function callFindings(rule: Rule, input: RuleCtxData): Finding[] {
  const checks = callChecks(rule);
  if (checks === null) return [];
  // A change seen in the inventory with no call behind it (mode diff), and a coverage note (a read that was not made,
  // held UNOBSERVED) that cites no call, have no call to time.
  const out = runEngine([rule], buildRuleCtx(input), "detect").findings.filter(
    (f) => f.mode !== "diff" && (f.state !== "UNOBSERVED" || f.evidence.some((c) => c.ref.startsWith("t/"))),
  );
  return checks === "all" ? out : out.filter((f) => checks.has(String(f.facts[rule.checkFact ?? "check"])));
}

const CALL_RULES = RULES.filter((r) => callChecks(r) !== null);

// Checks that read calls and that no positive fixture files: each rule's own tests hold them.
const UNFILED_CALL_CHECKS: Readonly<Record<string, readonly string[]>> = {
  "V-002": ["ev_bucket_unresolved", "ev_cmk_unresolved"],
  "V-003": ["INSTALL_PRINCIPAL", "NEW_USER_BY_NON_DEPLOYER", "SERVICE_LINKED_ROLE_CREATED"],
  "V-018": ["KMS_DECRYPT_SPIKE"],
  "V-027": ["DATA_UNREAD", "READ_BURST"],
  "V-037": ["origin_write_unread"],
  "V-045": ["EMBER_KMS_USED"],
};

describe("the time of a finding's latest call", () => {
  it("reads the calls of the rules the decision names, and no rule outside them", () => {
    expect(CALL_RULES.map((r) => r.id).sort()).toEqual(
      [
        "V-002",
        "V-003",
        "V-004",
        "V-005",
        "V-006",
        "V-008",
        "V-009",
        "V-012",
        "V-016",
        "V-017",
        "V-017a",
        "V-018",
        "V-019",
        "V-019a",
        "V-020a",
        "V-022",
        "V-024",
        "V-026",
        "V-027",
        "V-029",
        "V-030",
        "V-032",
        "V-037",
        "V-038",
        "V-043",
        "V-044",
        "V-045",
        "V-047",
        "V-052",
      ].sort(),
    );
  });

  it.each(CALL_RULES.map((r) => [r.id, r] as const))(
    "%s states it on every finding of a check that reads calls",
    (_id, rule) => {
      let held = 0;
      for (const path of rule.fixtures.positive) {
        for (const f of callFindings(rule, loadRuleFixture(path).input)) {
          held++;
          const at = f.facts.last_call_at;
          expect(typeof at === "string" && Number.isFinite(Date.parse(at)), `${path} ${f.title}`).toBe(true);
        }
      }
      expect(held, "a positive fixture files a finding of a check that reads calls").toBeGreaterThan(0);
    },
  );

  // Every check that reads calls is held to the fact by a positive fixture that files it, so a check added to a rule
  // cannot leave the fact out unseen; the checks no positive fixture files yet are named here, and only those.
  it.each(CALL_RULES.flatMap((r) => (callChecks(r) instanceof Set ? [[r.id, r] as const] : [])))(
    "%s: a positive fixture files every check that reads calls, save the ones named",
    (id, rule) => {
      const checks = callChecks(rule) as ReadonlySet<string>;
      const filed = new Set<string>();
      for (const path of rule.fixtures.positive) {
        for (const f of callFindings(rule, loadRuleFixture(path).input))
          filed.add(String(f.facts[rule.checkFact ?? "check"]));
      }
      expect([...checks].filter((c) => !filed.has(c)).sort()).toEqual([...(UNFILED_CALL_CHECKS[id] ?? [])].sort());
    },
  );

  // The same calls, once with the watch start after the latest of them (history: INFO, before_install) and once with
  // the watch start at it (judged in the rule's own band, as with no watch start at all).
  it.each(CALL_RULES.map((r) => [r.id, r] as const))(
    "%s: before the watch start INFO history, from it the rule's band",
    (_id, rule) => {
      for (const path of rule.fixtures.positive) {
        const input = loadRuleFixture(path).input;
        const unwatched = new Map(
          runEngine([rule], buildRuleCtx(input), "detect").findings.map((f) => [f.fingerprint, f]),
        );
        for (const f of callFindings(rule, input)) {
          const last = Date.parse(String(f.facts.last_call_at));
          const at = (ms: number) =>
            runEngine(
              [rule],
              buildRuleCtx({ ...input, run: { ...input.run, watching_since: new Date(ms).toISOString() } }),
              "detect",
            ).findings.find((g) => g.fingerprint === f.fingerprint);
          const before = at(last + 1);
          expect(before, `${path} ${f.title}: filed before the watch start`).toBeDefined();
          expect(
            [before?.severity.floor, before?.severity.ceiling, before?.facts.before_install],
            `${path} ${f.title}`,
          ).toEqual(
            f.rule_id === "V-019" && f.facts.check === "GD_SEVERE" && f.facts.native_open === true
              ? [f.severity.floor, f.severity.ceiling, true]
              : ["info", "info", true],
          );
          const from = at(last);
          expect(from, `${path} ${f.title}: filed from the watch start`).toBeDefined();
          expect(from?.facts.before_install, `${path} ${f.title}`).not.toBe(true);
          const own = unwatched.get(f.fingerprint) as Finding;
          expect([from?.severity.floor, from?.severity.ceiling], `${path} ${f.title}`).toEqual([
            own.severity.floor,
            own.severity.ceiling,
          ]);
        }
      }
    },
  );
});

it("distinguishes the paired checks and states public exclusions and grading", async () => {
  const { LANE_RULE_WHAT } = await import("../lane/rules/index.js");
  const what = (id: string) => catalog.rules.find((r) => r.id === id)?.what;
  for (const [id, first, second] of [
    ["V-017", "outbound traffic", "credential use"],
    ["V-019", "severe", "sensor coverage"],
  ] as const) {
    expect(what(id)).toMatch(new RegExp(first + ".*" + second));
    expect(what(id + "a")).toMatch(new RegExp(second + ".*" + first));
  }
  expect(what("V-020")).toMatch(/settings.*activity/);
  expect(what("V-020a")).toMatch(/user pool activity/);
  expect(what("V-020a")).toMatch(/excludes Cognito identity pools/i);
  expect(what("V-021")).toMatch(/medium.*declared egress/i);
  expect(LANE_RULE_WHAT["LR-03"]).toMatch(/successful.*excludes.*own/i);
});
