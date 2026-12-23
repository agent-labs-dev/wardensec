import { describe, expect, it } from "vitest";
import { KIND_SPECS } from "../../normalise/kinds.js";
import { ctxWith, entry } from "./__fixtures__/ctx.js";
import { bucket, instance, keyed, NOW, rule } from "./__fixtures__/estate.js";
import { type CustomEntry, runCustomRules } from "./engine.js";
import { buildFieldTable, FIELD_TABLE, FIELDS_SHA256, type FieldTable, fieldsSha256 } from "./fields.js";
import { captureRow, recordView } from "./read.js";
import type { Wdc1Rule } from "./types.js";
import {
  affectedByDelta,
  earlierTables,
  fieldLines,
  fieldsReadBy,
  RulesUpgradeRecord,
  replayFixtures,
  upgradeOnAdopt,
  upgradeOnRelease,
} from "./upgrade.js";

// written rules across releases. A fixture release that renames a field makes a rule that reads it stale and the
// adoption a detection shrink naming the rule; a release that keeps the fields replays every rule silently.

type Spec = (typeof KIND_SPECS)["s3.bucket"];
function tableWith(change: (fields: Spec["fields"]) => Spec["fields"]): FieldTable {
  const spec = KIND_SPECS["s3.bucket"];
  return buildFieldTable({ ...KIND_SPECS, "s3.bucket": { ...spec, fields: change(spec.fields) } });
}
const RENAMED = tableWith((fs) =>
  fs.map((f) => (f.path === "Versioning.Status" ? { ...f, path: "Versioning.State" } : f)),
);
const ADDED = tableWith((fs) => [...fs, { path: "Versioning.Since", cls: "material", spec: { t: "timestamp" } }]);
// The same name, now a name compared as a keyed hash: its type narrows to attacker text.
const NARROWED = tableWith((fs) =>
  fs.map((f) => (f.path === "Versioning.Status" ? { path: f.path, cls: "material", spec: { t: "named" } } : f)),
);

const kindFields = FIELD_TABLE.kinds["s3.bucket"] ?? [];
const row = (b: ReturnType<typeof bucket>) => captureRow(recordView(b, NOW), kindFields);
const UNVERSIONED: Wdc1Rule = rule(
  { over: "asset", kind: "s3.bucket", where: { ne: ["Versioning.Status", "Enabled"] } },
  {
    title: "Buckets without versioning",
    tests: {
      matched: [row(bucket(1, { versioning: "Suspended" }))],
      unmatched: [row(bucket(2, { versioning: "Enabled" }))],
    },
  },
);
const PACK_UNVERSIONED: CustomEntry = entry(
  { ...UNVERSIONED, id: "P-007" as never, severity: "high" },
  { provenance: "pack" },
);
const IMDS: Wdc1Rule = rule(
  { over: "asset", kind: "ec2.instance", where: { eq: ["MetadataOptions.HttpTokens", "optional"] } },
  { id: "CR-002" },
);

function stepOn(table: FieldTable, custom: CustomEntry[], pack: CustomEntry[] = []) {
  const ctx = ctxWith([
    bucket(1, { versioning: "Suspended" }),
    bucket(2, { versioning: "Enabled" }),
    instance(1, { tokens: "optional" }),
  ]);
  return runCustomRules({
    snapshot: ctx.snapshot,
    coverage: ctx.coverage,
    now: ctx.clock.now,
    hub_account: ctx.run.hub_account,
    keyed,
    table,
    fields_sha256: fieldsSha256(table),
    custom,
    pack,
  });
}

describe("written rules across releases", () => {
  it("captures fixtures the current table replays as signed", () => {
    expect(UNVERSIONED.tests.matched[0]?.fields["Versioning.Status"]).toEqual(["Suspended"]);
    expect(replayFixtures(UNVERSIONED, FIELD_TABLE, keyed)).toBe(0);
  });

  it("a release that renames a field: the rule reading it is stale and UNOBSERVED every run, its neighbours run", () => {
    expect(fieldsSha256(RENAMED)).not.toBe(FIELDS_SHA256);
    const r = stepOn(RENAMED, [entry(UNVERSIONED), entry(IMDS)], [PACK_UNVERSIONED]);
    expect(r.signals.map((s) => [s.code, s.subject])).toEqual([
      ["CUSTOM_RULE_STALE", "P-007"],
      ["CUSTOM_RULE_STALE", "CR-001"],
    ]);
    expect(r.unobserved).toEqual([
      { rule_id: "P-007", provenance: "pack", need: "s3.bucket", status: "STALE" },
      { rule_id: "CR-001", provenance: "custom", need: "s3.bucket", status: "STALE" },
    ]);
    expect(r.findings.map((f) => f.rule_id)).toEqual(["CR-002"]);
    const u = upgradeOnAdopt({
      table: RENAMED,
      keyed,
      hub_account: "123456789012",
      customer: [entry(UNVERSIONED), entry(IMDS)],
      pack: [PACK_UNVERSIONED],
    });
    expect(u.rules).toEqual([
      { rule_id: "P-007", provenance: "pack", status: "stale", refusal: "WDC_FIELD" },
      { rule_id: "CR-001", provenance: "custom", status: "stale", refusal: "WDC_FIELD" },
      { rule_id: "CR-002", provenance: "custom", status: "unchanged" },
    ]);
    // STALE is the rules step's, raised every run; the first-run replay adds nothing for it.
    expect(u.signals).toEqual([]);
  });

  it("the rename is a detection shrink: its field line is removed, and the Adopt card names the rules it affects", () => {
    const before = new Set(fieldLines(FIELD_TABLE));
    const after = new Set(fieldLines(RENAMED));
    const delta = [
      ...[...before].filter((l) => !after.has(l)).map((l) => `- rule field ${l}`),
      ...[...after].filter((l) => !before.has(l)).map((l) => `+ rule field ${l}`),
    ];
    expect(delta).toContain("- rule field s3.bucket Versioning.Status enum one plain");
    expect(delta).toContain("- rule field s3.bucket Versioning.Status = Enabled");
    expect(delta).toContain("+ rule field s3.bucket Versioning.State enum one plain");
    expect(affectedByDelta(delta, [entry(UNVERSIONED), entry(IMDS), PACK_UNVERSIONED])).toEqual({
      customer: ["CR-001"],
      pack: ["P-007"],
    });
  });

  it("a release that only adds a field removes no line, names no rule, and replays every rule silently", () => {
    const before = new Set(fieldLines(FIELD_TABLE));
    expect(fieldLines(ADDED).filter((l) => !before.has(l))).toEqual(["s3.bucket Versioning.Since age_days one plain"]);
    expect([...before].filter((l) => !new Set(fieldLines(ADDED)).has(l))).toEqual([]);
    const r = stepOn(ADDED, [entry(UNVERSIONED), entry(IMDS)], [PACK_UNVERSIONED]);
    expect(r.signals).toEqual([]);
    expect(r.findings.map((f) => f.rule_id).sort()).toEqual(["CR-001", "CR-002", "P-007"]);
    const u = upgradeOnAdopt({
      table: ADDED,
      keyed,
      hub_account: "123456789012",
      customer: [entry(UNVERSIONED), entry(IMDS)],
      pack: [PACK_UNVERSIONED],
    });
    expect(u.signals).toEqual([]);
    expect(u.rules.every((x) => x.status === "unchanged")).toBe(true);
  });

  it("a field that narrows to attacker text still validates, but its fixtures answer otherwise: CUSTOM_RULE_CHANGED", () => {
    expect(fieldLines(NARROWED)).toContain("s3.bucket Versioning.Status keyed_text one attacker");
    const u = upgradeOnAdopt({
      table: NARROWED,
      keyed,
      hub_account: "123456789012",
      customer: [entry(UNVERSIONED)],
      pack: [],
    });
    expect(u.rules).toEqual([{ rule_id: "CR-001", provenance: "custom", status: "changed", fixtures_differ: 1 }]);
    expect(u.signals).toEqual([
      expect.objectContaining({
        code: "CUSTOM_RULE_CHANGED",
        subject: "CR-001",
        facts: expect.objectContaining({ fixtures_differ: 1 }),
      }),
    ]);
  });

  it("knows which fields a rule reads, through its join and its kind", () => {
    const r = rule({
      over: "asset",
      kind: "ec2.instance",
      where: { eq: ["MetadataOptions.HttpTokens", "optional"] },
      join: { via: "instance_role", where: { lt: ["CreateDate", 30] }, mode: "any" },
    });
    expect([...fieldsReadBy(r)].sort()).toEqual([
      "ec2.instance *",
      "ec2.instance MetadataOptions.HttpTokens",
      "iam.role *",
      "iam.role CreateDate",
    ]);
  });
});

// (wiring audit 2, A3): the first run under a release's field table calls upgradeOnAdopt over every written rule, and
// affectedByDelta over the field lines the table a rule was written against had and this one does not, read from that
// table's own upgrade record. Its record is what the run writes once, so the next run under the table does not upgrade
// again (src/run/e2e.custom-rules.test.ts holds that through whole runs).
describe("the first run of a release", () => {
  const OLD = "1".repeat(64);
  const written = (body: Wdc1Rule, fields_sha256: string) => entry({ ...body, fields_sha256 });
  const oldRecord = (lines: string[]): RulesUpgradeRecord => ({
    v: 1,
    fields_sha256: OLD,
    field_lines: lines,
    rules: [],
    affected: { customer: [], pack: [] },
  });

  it("upgrades an older rule: validates it against this table and names the one whose fixtures now differ", () => {
    // Its captured "matched" row is a bucket with versioning on, which this table answers as unmatched.
    const drifted = { ...UNVERSIONED, tests: { matched: [row(bucket(9, { versioning: "Enabled" }))], unmatched: [] } };
    const up = upgradeOnRelease({
      table: FIELD_TABLE,
      fields_sha256: FIELDS_SHA256,
      keyed,
      hub_account: "111122223333",
      customer: [written(drifted, OLD), entry(IMDS)],
      pack: [],
      earlier: new Map(),
    });
    expect(up.result.signals.map((x) => [x.code, x.subject])).toEqual([["CUSTOM_RULE_CHANGED", "CR-001"]]);
    expect(up.record.rules.map((r) => [r.rule_id, r.status])).toEqual([
      ["CR-001", "changed"],
      ["CR-002", "unchanged"],
    ]);
    expect(up.record.fields_sha256).toBe(FIELDS_SHA256);
    expect(up.record.field_lines).toEqual(fieldLines(FIELD_TABLE));
    expect(RulesUpgradeRecord.safeParse(up.record).success).toBe(true);
  });

  it("names the rules a removed field affects, from the older table's own record", () => {
    // The older table had a field this one does not: a rule written against it reads that field.
    const lines = [
      ...fieldLines(FIELD_TABLE).filter((l) => !l.startsWith("s3.bucket Versioning.Status")),
      "s3.bucket Versioning.Status enum one plain",
    ];
    const gone = "s3.bucket Versioning.Gone enum one plain";
    const up = upgradeOnRelease({
      table: RENAMED,
      fields_sha256: fieldsSha256(RENAMED),
      keyed,
      hub_account: "111122223333",
      customer: [written(UNVERSIONED, OLD), written(IMDS, OLD)],
      pack: [],
      earlier: new Map([[OLD, oldRecord([...lines, gone])]]),
    });
    expect(up.record.affected).toEqual({ customer: ["CR-001"], pack: [] });
    expect(up.record.rules.find((r) => r.rule_id === "CR-001")?.status).toBe("stale");
  });

  it("without the older table's record names no rule, and still upgrades every one", () => {
    const up = upgradeOnRelease({
      table: RENAMED,
      fields_sha256: fieldsSha256(RENAMED),
      keyed,
      hub_account: "111122223333",
      customer: [written(UNVERSIONED, OLD)],
      pack: [],
      earlier: new Map(),
    });
    expect(up.record.affected).toEqual({ customer: [], pack: [] });
    expect(up.record.rules).toHaveLength(1);
  });

  it("reads only the older tables the written rules name", () => {
    expect(earlierTables([written(UNVERSIONED, OLD), entry(IMDS), written(IMDS, OLD)], FIELDS_SHA256)).toEqual([OLD]);
    expect(earlierTables([entry(IMDS)], FIELDS_SHA256)).toEqual([]);
  });
});
