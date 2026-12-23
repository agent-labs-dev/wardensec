import { describe, expect, it } from "vitest";
import type { EvidenceRecord } from "../model/index.js";
import { type Finding, fingerprintFor, GENESIS_CHAIN_HASH, RunLedgerRecord, stateKeys } from "../model/index.js";
import {
  ACCOUNT,
  accessKeyRecord,
  baseInput,
  KEY_H,
  KEY_H2,
  NOW,
  REGION,
  receipt,
} from "../rules/__fixtures__/estate.js";
import { cite, makeFinding } from "../rules/build.js";
import { buildRuleCtx, parseRuleCtxInput } from "../rules/ctx.js";
import { runEngine, unobservedFromBaseline } from "../rules/engine.js";
import { type CheckDecl, type Rule, stateSnapshot } from "../rules/types.js";
import {
  BUCKET,
  fakeBucket,
  INSTANCE,
  ledgerFor,
  manifestFor,
  RUN_B,
  silentLog,
  snapshotFor,
} from "../state/__fixtures__/fakes.js";
import { type HeldRead, readHeldState } from "../state/held.js";
import { objectsListBytes } from "../state/rc.js";
import { type ListedObject, objectBytes, StateStore } from "../state/s3.js";
import { heldKinds } from "./steps/rules.js";

// (snapshot needs, 3.9): an hourly check that also needs state reads the newest chained full run's snapshot at the
// bytes that run sealed, never whatever its key holds now; a snapshot older than the check's max_age_hours (26) leaves
// the check UNOBSERVED, and its findings carry state_age_hours.

const FINISHED = "2026-09-08T06:30:00Z";
const HOUR = 3_600_000;

async function sealedFullRun() {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const listed: ListedObject[] = [];
  const sink = (o: ListedObject) => listed.push(o);
  const snapshot = snapshotFor(RUN_B);
  await store.putSnapshot(snapshot, sink);
  await store.putManifest(manifestFor(RUN_B), sink);
  const list = objectsListBytes(listed);
  bucket.objects.set(stateKeys.objects(INSTANCE, RUN_B), list);
  const { rc: _rc, schema: _schema, ...plain } = ledgerFor(RUN_B, GENESIS_CHAIN_HASH, { finished: FINISHED });
  const { sealRun } = await import("../state/rc.js");
  const record = RunLedgerRecord.parse(sealRun(plain, list, null));
  const kind = snapshot.evidence[0]?.kind;
  if (kind === undefined) throw new Error("fixture snapshot has no evidence");
  return { bucket, store, record, kind };
}

const at = (hours: number) => new Date(Date.parse(FINISHED) + hours * HOUR);

describe("the held full-run snapshot, read by version", () => {
  it("reads the sealed snapshot of the newest chained full run, only the kinds asked for, with its age", async () => {
    const { store, record, kind } = await sealedFullRun();
    const held = await readHeldState(store, record, at(5.5), new Set([kind]));
    expect(held.status).toBe("read");
    expect(held.run_id).toBe(RUN_B);
    expect(held.age_hours).toBe(5.5);
    expect(held.evidence.map((e) => e.kind)).toEqual([kind]);
    expect(held.receipts).toEqual(manifestFor(RUN_B).coverage.receipts);
    expect((await readHeldState(store, record, at(1), new Set(["kms.key"]))).evidence).toEqual([]);
  });

  it("never judges bytes other than the sealed ones: a rewritten snapshot, manifest or list is unreadable", async () => {
    const kinds = (k: string) => new Set([k]) as Set<never>;
    {
      const { bucket, store, record, kind } = await sealedFullRun();
      bucket.putGzJson(stateKeys.snapshot(INSTANCE, RUN_B), { ...snapshotFor(RUN_B), evidence: [] });
      expect((await readHeldState(store, record, at(1), kinds(kind))).status).toBe("unreadable");
    }
    {
      const { bucket, store, record, kind } = await sealedFullRun();
      bucket.objects.set(stateKeys.manifest(INSTANCE, RUN_B), objectBytes(JSON.stringify(manifestFor(RUN_B))));
      expect((await readHeldState(store, record, at(1), kinds(kind))).status).toBe("unreadable");
    }
    {
      const { bucket, store, record, kind } = await sealedFullRun();
      bucket.objects.set(stateKeys.objects(INSTANCE, RUN_B), objectBytes("[]"));
      expect((await readHeldState(store, record, at(1), kinds(kind))).status).toBe("unreadable");
    }
    {
      const { bucket, store, record, kind } = await sealedFullRun();
      bucket.objects.delete(stateKeys.snapshot(INSTANCE, RUN_B));
      expect((await readHeldState(store, record, at(1), kinds(kind))).status).toBe("unreadable");
    }
  });

  it("no chained full run, or a record with no seal, holds nothing", async () => {
    const { store, record, kind } = await sealedFullRun();
    expect((await readHeldState(store, null, at(1), new Set([kind]))).status).toBe("none");
    const { rc: _rc, schema: _schema, ...unsealed } = record;
    const none = await readHeldState(store, RunLedgerRecord.parse(unsealed), at(1), new Set([kind]));
    expect(none).toMatchObject({ status: "none", age_hours: null, evidence: [] });
  });
});

// The engine side: a check with snapshot needs judged on the held state.
// The hourly run's own page, and the full run's page only the held check may cite.
const REC = accessKeyRecord("AKIA0001", KEY_H, "Active");
const HELD_REC = accessKeyRecord("AKIA0002", KEY_H2, "Inactive");
const HELD_CHECK: CheckDecl = {
  id: "KEY_USED_AFTER_REVOKE",
  mode: "log",
  needs: ["ev:tamper/StopLogging"],
  snapshot_needs: { kinds: ["iam.access_key"], max_age_hours: 26 },
};
const TRAIL_CHECK: CheckDecl = { id: "TRAIL_STOPPED", mode: "log", needs: ["ev:tamper/StopLogging"] };

function emit(r: Rule, check: string, key: string, page: EvidenceRecord = REC): Finding {
  return makeFinding(
    r,
    { now: NOW },
    {
      conditionKeys: [check, key],
      mode: "log",
      account: ACCOUNT,
      region: "global",
      resources: [],
      evidence: [cite(page, ["material.status"])],
      facts: { check, key },
      attack: { attck: [], sources: ["aws ID-01"] },
      exposure: { internet: false, external_principal: false },
    },
  );
}

const rule: Rule = {
  id: "V-004",
  version: "1.0",
  title: "Test rule",
  pack: "core",
  mode: ["log"],
  band: ["medium", "critical"],
  sources: ["aws ID-01"],
  // A check's snapshot needs are needs of the rule (the contract).
  needs: ["ev:tamper/StopLogging", "iam.access_key"],
  checkFact: "check",
  checks: [HELD_CHECK, TRAIL_CHECK],
  remediation: "R-04",
  fixtures: { positive: ["p"], negative: ["n"], empty: ["e"] },
  // The held check reads its state where a check with snapshot needs reads it; the trail check reads nothing.
  evaluate: (ctx) => [
    ...stateSnapshot(ctx)
      .byKind("iam.access_key")
      .map((page) => emit(rule, HELD_CHECK.id, "k1", page)),
    emit(rule, TRAIL_CHECK.id, "t1"),
  ],
  fingerprint: (f) => fingerprintFor("V-004", 1, [String(f.facts.check), String(f.facts.key)]),
};

function heldRead(patch: Partial<HeldRead> = {}): HeldRead {
  return {
    status: "read",
    run_id: RUN_B,
    age_hours: 5,
    evidence: [HELD_REC],
    receipts: [receipt("iam")],
    regions_by_account: { [ACCOUNT]: [REGION] },
    clusters: [],
    ...patch,
  };
}

// An hourly run: its own page (REC) and receipts; the held IAM state is the full run's. The own `iam` receipt only
// vouches for REC, the page the trail check cites: the held check is judged on the held receipts alone.
function hourly(held: HeldRead | undefined) {
  const input = baseInput({
    run: { run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN", hub_account: ACCOUNT, profile: "log" },
    evidence: [REC],
    receipts: [receipt("cloudtrail-events", { region: REGION }), receipt("iam")],
    ...(held === undefined ? {} : { held }),
  });
  return buildRuleCtx(parseRuleCtxInput(input).data);
}

describe("snapshot needs in the engine", () => {
  it("a fresh held snapshot: the check runs on the full run's state and its findings carry state_age_hours", () => {
    const out = runEngine([rule], hourly(heldRead({ age_hours: 25.9 })), "detect");
    const held = out.findings.find((f) => f.facts.check === HELD_CHECK.id);
    expect(held?.facts.state_age_hours).toBe(25);
    // Only a check that read the held state says how old it was.
    expect(out.findings.find((f) => f.facts.check === TRAIL_CHECK.id)?.facts.state_age_hours).toBeUndefined();
    expect(out.rejected).toEqual([]);
    expect(out.needs.find((n) => n.check === HELD_CHECK.id)).toMatchObject({ met: true, missing: [] });
  });

  it("only a check that read the held state may cite its pages", () => {
    const thief: Rule = { ...rule, evaluate: () => [emit(thief, TRAIL_CHECK.id, "t1", HELD_REC)] };
    const out = runEngine([thief], hourly(heldRead()), "detect");
    expect(out.findings).toEqual([]);
    expect(out.rejected[0]?.violations[0]?.detail).toBe("cites evidence absent from the snapshot");
  });

  it("older than 26 h: the check is UNOBSERVED and named in coverage; the rule's other checks run", () => {
    const out = runEngine([rule], hourly(heldRead({ age_hours: 26.01 })), "detect");
    expect(out.findings.map((f) => f.facts.check)).toEqual([TRAIL_CHECK.id]);
    expect(out.skipped).toEqual([{ rule_id: "V-004", check: HELD_CHECK.id, missing: ["iam.access_key"] }]);
    expect(out.needs.find((n) => n.check === HELD_CHECK.id)).toMatchObject({ met: false, held: "stale" });
    // Yesterday's finding of that check is held UNOBSERVED, never RESOLVED.
    const prior = { ...emit(rule, HELD_CHECK.id, "k1", HELD_REC), state: "OPEN" as const };
    expect(unobservedFromBaseline([prior], out.findings, out.unobserved).map((f) => f.state)).toEqual(["UNOBSERVED"]);
  });

  it("no chained full run, or a snapshot that is not the sealed one: the check is UNOBSERVED", () => {
    for (const status of ["none", "unreadable"] as const) {
      const out = runEngine([rule], hourly(heldRead({ status, age_hours: null, evidence: [] })), "detect");
      expect(out.findings.map((f) => f.facts.check)).toEqual([TRAIL_CHECK.id]);
      expect(out.needs.find((n) => n.check === HELD_CHECK.id)).toMatchObject({ met: false, held: status });
    }
  });

  it("a kind the full run did not read at a scope leaves the check unobserved there", () => {
    const failed = receipt("iam", { status: "FAILED" });
    const out = runEngine([rule], hourly(heldRead({ receipts: [failed] })), "detect");
    expect(out.skipped.map((s) => s.check)).toEqual([HELD_CHECK.id]);
    expect(out.unobserved.some((u) => u.check === HELD_CHECK.id && u.need === "iam.access_key")).toBe(true);
  });

  it("a full run judges the snapshot needs on its own receipts", () => {
    const full = (receipts: ReturnType<typeof receipt>[]) =>
      buildRuleCtx(parseRuleCtxInput(baseInput({ evidence: [REC], receipts })).data);
    const met = runEngine([rule], full([receipt("iam"), receipt("cloudtrail-events", { region: REGION })]), "detect");
    expect(met.findings.map((f) => f.facts.check).sort()).toEqual([HELD_CHECK.id, TRAIL_CHECK.id].sort());
    expect(met.findings.every((f) => f.facts.state_age_hours === undefined)).toBe(true);
    const unmet = runEngine([rule], full([receipt("cloudtrail-events", { region: REGION })]), "detect");
    expect(unmet.skipped).toEqual([{ rule_id: "V-004", check: HELD_CHECK.id, missing: ["iam.access_key"] }]);
  });

  it("an optional sensor that is absent is a coverage note, never a skip", () => {
    const sensed: Rule = {
      ...rule,
      needs: ["ev:tamper/StopLogging"],
      checks: [{ ...TRAIL_CHECK, optional: ["flow.source"] }],
      evaluate: () => [emit(sensed, TRAIL_CHECK.id, "t1")],
    };
    const out = runEngine([sensed], hourly(undefined), "detect");
    expect(out.findings).toHaveLength(1);
    expect(out.needs).toEqual([
      {
        rule_id: "V-004",
        check: TRAIL_CHECK.id,
        met: true,
        missing: [],
        scopes_unmet: 0,
        optional_missing: ["flow.source"],
      },
    ]);
  });

  it("the rules step reads held state only for the kinds some check names", () => {
    expect(heldKinds([rule])).toEqual(new Set(["iam.access_key"]));
    expect(heldKinds([{ ...rule, checks: [TRAIL_CHECK] }]).size).toBe(0);
  });
});
