import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { type Finding, Finding as FindingSchema, type KeyedHash } from "../../model/index.js";
import { ACCOUNT, baseInput, healthyReceipts, receipt } from "../__fixtures__/estate.js";
import {
  attemptedEstate,
  baitEvent,
  baitRecord,
  OUTSIDER_H,
  quietEstate,
  ROLE_HANDLE,
  ROLE_ID_H,
  T_MINUS,
  V044_FIXTURES,
  WRITER_H,
  WRITER_KEY_H,
  writtenEstate,
} from "../__fixtures__/V-044.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine, unobservedFromBaseline } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { CODES, TITLES, V044 } from "./V-044.js";

// V-044: text planted to steer an AI reviewer. The subject is the writer, never the carrier; refused and outside
// attempts are one info row a day; the text itself is never read, kept or rendered.

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput(input)));
  const out = runEngine([V044], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

function byCode(findings: readonly Finding[], code: string): Finding {
  const f = findings.find((x) => x.facts.code === code);
  if (f === undefined) throw new Error(`no finding with code ${code}`);
  return f;
}

describe("V-044 text planted to steer an AI reviewer", () => {
  it("names the writer of a successful in-estate write, HIGH on IAM, and cites every write", () => {
    const out = run(writtenEstate());
    const w = byCode(out.findings, CODES.written);
    expect(w).toMatchObject({ title: TITLES.written, mode: "log", state: "NEW", account: ACCOUNT });
    expect(w.severity).toMatchObject({ floor: "high", ceiling: "high" });
    expect(w.facts).toMatchObject({
      principal_h: WRITER_H,
      events: 2,
      event_names: 2,
      bait_fields: 2,
      sensitive_target: true,
      by_deployer: false,
    });
    expect(w.evidence).toHaveLength(2);
    expect(w.evidence[0]?.fields).toContain("bait");
    expect(w.resources).toEqual([{ handle: "user-7", type: "principal:IAMUser", asset_class: "identity" }]);
    expect(FindingSchema.safeParse(w).success).toBe(true);
  });

  it("is MEDIUM when no write went to IAM or a sensor", () => {
    const e = baitEvent(
      { principal_h: WRITER_H, access_key_h: WRITER_KEY_H, name: "PutParameter", source: "ssm.amazonaws.com" },
      ["requestParameters.description"],
    );
    const w = byCode(run({ events: [e] }).findings, CODES.written);
    expect(w.severity.floor).toBe("medium");
    expect(w.facts.sensitive_target).toBe(false);
  });

  it("files the carrier at MEDIUM for a classed asset, INFO otherwise, citing the writer when the window has it", () => {
    const out = run(writtenEstate());
    const p = byCode(out.findings, CODES.present);
    expect(p).toMatchObject({ title: TITLES.present, mode: "state", region: "global" });
    expect(p.severity.floor).toBe("medium");
    expect(p.facts).toMatchObject({
      kind: "iam.role",
      target_h: ROLE_ID_H,
      bait_fields: 1,
      classed_asset: true,
      writer_seen: true,
      writer_h: WRITER_H,
    });
    expect(p.evidence.map((c) => c.fields)).toEqual([
      ["material.Tags[0].Value"],
      ["event_name", "event_source", "bait", "principal.arn_h", "principal.in_org"],
    ]);
    // Without the write in the window, the record still carries the text; the writer is not seen.
    const alone = run({ evidence: writtenEstate().evidence ?? [] });
    const unseen = byCode(alone.findings, CODES.present);
    expect(unseen.facts).toMatchObject({ writer_seen: false });
    expect(unseen.facts.writer_h).toBeUndefined();
    const plain = baitRecord({
      kind: "iam.role",
      stableId: "AROAEXAMPLE0000000045",
      idH: ROLE_ID_H,
      handle: ROLE_HANDLE,
      type: "AWS::IAM::Role",
      assetClass: "none",
      baitPath: "material.Description",
    });
    expect(byCode(run({ evidence: [plain] }).findings, CODES.present).severity.floor).toBe("info");
  });

  // A record a change check judges was read by another run (the full scan, or a five-minute check), so its handle is
  // that run's number: the writer is the write whose own resource has the record's keyed ARN, whatever its handle.
  it("joins a record another run read to its writer by the keyed ARN, never by a handle this run gave another", () => {
    const { evidence = [], events = [] } = writtenEstate();
    const record = evidence[0] as NonNullable<typeof evidence>[number];
    const held = { ...record, collector_run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMP" } as typeof record;
    const by = { principal_h: WRITER_H, access_key_h: WRITER_KEY_H };
    // The fixture's write names another role under the record's handle number: no writer.
    const other = byCode(run({ evidence: [held], events }).findings, CODES.present);
    expect(other.facts).toMatchObject({ writer_seen: false });
    // A write naming the role by its ARN, under this run's own handle for it: the writer.
    const tag = baitEvent({ ...by, name: "TagRole", time: T_MINUS(50) }, ["requestParameters.tags"], {
      type: "AWS::IAM::Role",
      arn_h: held.material.Arn_h as KeyedHash,
      handle: "res-9",
    });
    const own = byCode(run({ evidence: [held], events: [tag] }).findings, CODES.present);
    expect(own.facts).toMatchObject({ writer_seen: true, writer_h: WRITER_H });
  });

  it("folds refused, outside and failed sign-in attempts into one INFO row per account, naming no subject", () => {
    const out = run(attemptedEstate());
    expect(out.findings).toHaveLength(1);
    const a = byCode(out.findings, CODES.attempted);
    expect(a).toMatchObject({ title: TITLES.attempted, mode: "log", resources: [] });
    expect(a.severity.floor).toBe("info");
    expect(a.facts).toMatchObject({ days: 1, events: 3, refused: 1, outside: 1 });
    expect(a.exposure.external_principal).toBe(true);
    expect(JSON.stringify(a)).not.toContain(OUTSIDER_H);
    // A second day in the window is counted on the same row: its identity is the account, never a date.
    const yesterday = baitEvent({ principal_h: OUTSIDER_H, in_org: false, name: "TagRole", time: T_MINUS(20 * 60) }, [
      "userAgent",
    ]);
    const two = run({ events: [...(attemptedEstate().events ?? []), yesterday] }).findings;
    const rows = two.filter((f) => f.facts.code === CODES.attempted);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.facts).toMatchObject({ days: 2, events: 4, outside: 2 });
    expect(rows[0]?.fingerprint).toBe(a.fingerprint);
  });

  it("an attempt never becomes a writer: an outsider cannot choose who the reviewer looks at", () => {
    const out = run(attemptedEstate());
    expect(out.findings.some((f) => f.facts.code === CODES.written)).toBe(false);
  });

  it("files nothing for writes and records with nothing planted, or a successful read that carried bait", () => {
    expect(run(quietEstate()).findings).toEqual([]);
  });

  it("keeps the identity when the planted text moves: the writer, the record and the day key the finding", () => {
    const a = byCode(run(writtenEstate()).findings, CODES.written);
    const estate = writtenEstate();
    const moved = {
      ...estate,
      events: (estate.events ?? []).map((e) => ({ ...e, bait: ["requestParameters.description"] })),
    };
    const b = byCode(run(moved).findings, CODES.written);
    expect(b.fingerprint).toBe(a.fingerprint);
    for (const f of run(writtenEstate()).findings) expect(V044.fingerprint(f)).toBe(f.fingerprint);
  });

  it("holds the event checks UNOBSERVED when the event read failed, and still reads the records", () => {
    const failed = [
      ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
      receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
    ];
    const out = run({ ...writtenEstate(), receipts: failed });
    expect(out.skipped.map((s) => s.check).sort()).toEqual([CODES.attempted, CODES.written]);
    expect(out.findings.map((f) => f.facts.code)).toEqual([CODES.present]);
  });

  it("holds a carrier UNOBSERVED while its own kind goes unread, and resolves it only on a positive re-read", () => {
    const base = byCode(run(writtenEstate()).findings, CODES.present);
    const failing = (collector: "iam" | "s3") => [
      ...healthyReceipts().filter((r) => r.collector !== collector),
      receipt(collector, { status: "FAILED", reason: "AccessDenied" }),
    ];
    const held = (receipts: ReturnType<typeof healthyReceipts>) => {
      const out = run({ receipts });
      return unobservedFromBaseline([base], out.findings, out.unobserved).map((f) => [f.fingerprint, f.state]);
    };
    // The role read failed: no record was read, so nothing is emitted, and the carrier is not called fixed.
    expect(held(failing("iam"))).toEqual([[base.fingerprint, "UNOBSERVED"]]);
    // Another kind's failure holds nothing of it; a healthy re-read with nothing planted resolves it.
    expect(held(failing("s3"))).toEqual([]);
    expect(held(healthyReceipts())).toEqual([]);
  });

  it("reads no side-table string and never the text (I5)", () => {
    const source = readFileSync(new URL("./V-044.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(/\.untrusted|STR#|ua_class|request\.userName|request\.roleName/);
  });

  it("declares its contract: three checks keyed on facts.code, the R-22 template, the catalog row", () => {
    expect(V044.titles).toEqual([TITLES.written, TITLES.present, TITLES.attempted]);
    expect(V044.checks?.map((c) => [c.id, c.mode, c.needs])).toEqual([
      [CODES.written, "log", ["ev:write_sample"]],
      [CODES.present, "state", []],
      [CODES.attempted, "log", ["ev:write_sample"]],
    ]);
    // The record check names the fact that carries its record's kind: that kind's receipts hold its findings.
    expect(V044.checks?.map((c) => c.record_kind_fact)).toEqual([undefined, "kind", undefined]);
    expect(V044).toMatchObject({ checkFact: "code", band: ["info", "high"], remediation: "R-22", pack: "core" });
    expect(ruleContractViolations(V044)).toEqual([]);
    expect(catalogMismatches(V044, catalogEntry(loadCatalog(), "V-044"))).toEqual([]);
    // V-044 was the newest rule until V-013 and V-015 replaced the list's contents, as rules/index.ts asks.
    expect(RULES_INTRODUCED_HERE).not.toContain("V-044");
  });

  it("ships fixtures that hold, and the scenario file lists exactly the paths the rule declares", () => {
    const declared = [...V044.fixtures.positive, ...V044.fixtures.negative, ...V044.fixtures.empty].sort();
    expect(V044_FIXTURES.map((f) => f.path).sort()).toEqual(declared);
    for (const { path, fixture } of V044_FIXTURES) {
      const loaded = loadRuleFixture(path);
      expect(loaded.name).toBe(fixture.name);
      expect(runFixture(V044, loaded).failures).toEqual([]);
    }
  });
});
