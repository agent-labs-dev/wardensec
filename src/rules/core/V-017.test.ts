import { describe, expect, it } from "vitest";
import { type Finding, Finding as FindingSchema } from "../../model/index.js";
import { ACCOUNT, baseInput, event, healthyReceipts, REGION, receipt } from "../__fixtures__/estate.js";
import { eniKey, flowEgressRecord } from "../__fixtures__/flow.js";
import {
  at,
  egressEstate,
  flowReceipts,
  SWEEP_NET_H,
  SWEEP_REGIONS,
  SWEEPER_H,
  sweepEstate,
  sweepEvents,
  V017_FIXTURES,
} from "../__fixtures__/V-017.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { CODES, TITLES, V017 } from "./V-017.js";

// V-017: the probing rule's flow-egress and region-sweep checks. V-017a keeps its own codes (moving them would re-key
// open findings); this rule adds what the flow sensor's egress rows and the window's spread prove.

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput(input)));
  const out = runEngine([V017], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

function byFact(findings: readonly Finding[], key: string, value: unknown): Finding {
  const f = findings.find((x) => x.facts[key] === value);
  if (f === undefined) throw new Error(`no finding with ${key}=${String(value)}`);
  return f;
}

describe("V-017 egress to a Tor exit or a listed address", () => {
  it("files one row per interface and listed class, CRITICAL for bulk or several peers, citing the egress record", () => {
    const out = run(egressEstate());
    expect(out.findings).toHaveLength(2);
    const bad = byFact(out.findings, "peer_class", "known_bad");
    expect(bad).toMatchObject({ title: TITLES.EGRESS_LISTED_PEER, mode: "log", account: ACCOUNT, region: REGION });
    expect(bad.severity.assigned).toBe("critical");
    expect(bad.facts).toMatchObject({
      code: CODES.EGRESS_LISTED_PEER,
      interface_h: eniKey("web"),
      peers: 3,
      peers_total: 40,
      bytes_bucket: 26,
    });
    expect(bad.evidence).toHaveLength(1);
    expect(bad.evidence[0]?.fields).toEqual(
      expect.arrayContaining(["material.peer_class", "volatile.peers_count", "volatile.bytes_bucket"]),
    );
    const tor = byFact(out.findings, "peer_class", "tor_exit");
    expect(tor.severity.assigned).toBe("high");
    expect(tor.facts).toMatchObject({ peers: 1, bytes_bucket: 13 });
    for (const f of out.findings) expect(FindingSchema.safeParse(f).success).toBe(true);
  });

  it("is CRITICAL from three listed peers alone, and from bulk alone", () => {
    const many = run({ receipts: flowReceipts(), evidence: [flowEgressRecord("web", "tor_exit", { peers_count: 3 })] });
    expect(many.findings[0]?.severity.assigned).toBe("critical");
    const bulk = run({
      receipts: flowReceipts(),
      evidence: [flowEgressRecord("web", "tor_exit", { peers_count: 1, bytes: 2 ** 26 })],
    });
    expect(bulk.findings[0]?.severity.assigned).toBe("critical");
    const under = run({
      receipts: flowReceipts(),
      evidence: [flowEgressRecord("web", "tor_exit", { peers_count: 2, bytes: 2 ** 26 - 1 })],
    });
    expect(under.findings[0]?.severity.assigned).toBe("high");
  });

  it("never fires on the estate's own egress, AWS, the cloud or unknown peers", () => {
    const quiet = run({
      receipts: flowReceipts(),
      evidence: (["org_egress", "aws_service", "aws_cloud", "unknown"] as const).map((c) =>
        flowEgressRecord("web", c, { peers_count: 50, bytes: 2 ** 34 }),
      ),
    });
    expect(quiet.findings).toEqual([]);
  });

  it("keys a row on the interface and class, not on the volume: a busier day is the same finding", () => {
    const a = run(egressEstate()).findings;
    const b = run({
      receipts: flowReceipts(),
      evidence: [flowEgressRecord("web", "tor_exit", { peers_count: 2, flows: 99, bytes: 123_456 })],
    }).findings;
    const torA = byFact(a, "peer_class", "tor_exit");
    expect(b[0]?.fingerprint).toBe(torA.fingerprint);
    expect(byFact(a, "peer_class", "known_bad").fingerprint).not.toBe(torA.fingerprint);
  });

  it("holds the egress check UNOBSERVED when the flow logs were not read, and still judges the events", () => {
    const out = run({
      ...egressEstate(),
      ...sweepEstate(),
      receipts: [...healthyReceipts(), receipt("flowlogs", { status: "FAILED", reason: "AccessDenied" })],
    });
    expect(out.findings.map((f) => f.facts.code)).toEqual([CODES.REGION_SWEEP]);
    expect(out.skipped.filter((s) => s.rule_id === "V-017").map((s) => s.check)).toContain(CODES.EGRESS_LISTED_PEER);
  });
});

describe("V-017 one principal sweeping regions", () => {
  it("files a principal calling into five or more regions inside a minute from an outside network", () => {
    const out = run(sweepEstate());
    expect(out.findings).toHaveLength(1);
    const f = out.findings[0] as Finding;
    expect(f).toMatchObject({ title: TITLES.REGION_SWEEP, mode: "log", account: ACCOUNT });
    expect(f.region).toBeUndefined();
    expect(f.severity.assigned).toBe("high");
    expect(f.facts).toMatchObject({
      code: CODES.REGION_SWEEP,
      principal_h: SWEEPER_H,
      net_h: SWEEP_NET_H,
      regions: SWEEP_REGIONS.length,
      regions_written: 1,
      ip_class: "unknown",
      events: SWEEP_REGIONS.length,
    });
    expect(f.evidence).toHaveLength(SWEEP_REGIONS.length);
    expect(f.resources).toEqual([{ handle: "user-7", type: "IAMUser", asset_class: "identity" }]);
    expect(FindingSchema.safeParse(f).success).toBe(true);
  });

  it("retains a regional sweep without crediting denied or uncertain writes", () => {
    for (const outcome of [{ error_code: "AccessDenied" }, { request: { readOnlyUnknown: true } }]) {
      const events = sweepEvents({ writes: 6 }).map((e) => ({ ...e, ...outcome }));
      expect(run({ events }).findings[0]).toMatchObject({
        facts: { regions: 6, regions_written: 0 },
        severity: { assigned: "high" },
      });
    }
  });

  it("is CRITICAL from a hostile network, at ten regions with one call that is not a read, or when five were written", () => {
    expect(run({ events: sweepEvents({ ip_class: "tor_exit" }) }).findings[0]?.severity.assigned).toBe("critical");
    expect(run({ events: sweepEvents({ writes: 5 }) }).findings[0]?.severity.assigned).toBe("critical");
    expect(run({ events: sweepEvents({ writes: 4 }) }).findings[0]?.severity.assigned).toBe("high");
    const ten = [
      "us-east-1",
      "us-east-2",
      "us-west-1",
      "us-west-2",
      "eu-west-1",
      "eu-west-2",
      "eu-west-3",
      "eu-central-1",
      "ap-south-1",
      "ap-northeast-1",
    ].map((region, i) =>
      event({ principal_h: SWEEPER_H, region, time: at(i * 5), ip_class: "aws_cloud", read_only: true }),
    );
    // An inventory tool reads every region in a minute: HIGH. One write, one refused write or one call whose kind the
    // trail did not record among them, or a listed address, and the same width is CRITICAL.
    const reads = run({ events: ten }).findings[0];
    expect(reads?.severity.assigned).toBe("high");
    expect(reads?.facts).toMatchObject({ regions: 10, ip_class: "aws_cloud" });
    const oneOf = (change: (e: (typeof ten)[number]) => (typeof ten)[number]) =>
      run({ events: ten.map((e, i) => (i === 3 ? change(e) : e)) }).findings[0]?.severity.assigned;
    expect(oneOf((e) => ({ ...e, read_only: false }))).toBe("critical");
    expect(oneOf((e) => ({ ...e, read_only: false, error_code: "AccessDenied" }))).toBe("critical");
    expect(oneOf((e) => ({ ...e, request: { readOnlyUnknown: true } }))).toBe("critical");
    expect(oneOf((e) => ({ ...e, src: { ...e.src, ip_class: "tor_exit" } }))).toBe("critical");
    // A write after the last new region, in one already read, is outside the window and is found and cited all the same.
    const write = (time: string) =>
      event({
        principal_h: SWEEPER_H,
        region: "us-east-1",
        time,
        ip_class: "aws_cloud",
        name: "RunInstances",
        read_only: false,
      });
    const after = write(at(55));
    const wrote = run({ events: [...ten, after] }).findings[0];
    expect(wrote?.severity.assigned).toBe("critical");
    expect(wrote?.evidence.map((c) => c.ref)).toContain(after.tid);
    expect(run({ events: [...ten, write(at(600))] }).findings[0]?.severity.assigned).toBe("high");
  });

  it("counts regions inside one sliding minute: five regions over ten minutes is a walk, not a sweep", () => {
    const slow = SWEEP_REGIONS.slice(0, 5).map((region, i) =>
      event({ principal_h: SWEEPER_H, region, time: at(i * 61), ip_class: "unknown" }),
    );
    expect(run({ events: slow }).findings).toEqual([]);
    const edge = SWEEP_REGIONS.slice(0, 5).map((region, i) =>
      event({ principal_h: SWEEPER_H, region, time: at(i * 15), ip_class: "unknown" }),
    );
    expect(run({ events: edge }).findings).toHaveLength(1);
  });

  it("never fires on the estate's own egress, AWS acting for a principal, or calls a service made on its behalf", () => {
    for (const ip_class of ["org_egress", "aws_service"] as const) {
      const events = SWEEP_REGIONS.map((region, i) => event({ principal_h: SWEEPER_H, region, time: at(i), ip_class }));
      expect(run({ events }).findings, ip_class).toEqual([]);
    }
    const invoked = SWEEP_REGIONS.map((region, i) =>
      event({
        principal_h: SWEEPER_H,
        region,
        time: at(i),
        ip_class: "unknown",
        invoked_by: "cloudformation.amazonaws.com",
      }),
    );
    expect(run({ events: invoked }).findings).toEqual([]);
  });

  it("keeps principals apart and keys the row on account and principal", () => {
    const two = [
      ...sweepEvents(),
      ...SWEEP_REGIONS.slice(0, 3).map((region, i) =>
        event({ principal_h: "abababababababababababababababab", region, time: at(i), ip_class: "unknown" }),
      ),
    ];
    const out = run({ events: two });
    expect(out.findings).toHaveLength(1);
    const again = run({ events: sweepEvents({ writes: 3 }) });
    expect(again.findings[0]?.fingerprint).toBe(out.findings[0]?.fingerprint);
  });
});

describe("V-017 registration", () => {
  it("is registered and matches its catalog row and the rule contract; main already ships it", () => {
    expect(RULES).toContain(V017);
    expect(ruleContractViolations(V017)).toEqual([]);
    expect(catalogMismatches(V017, catalogEntry(loadCatalog(), "V-017"))).toEqual([]);
    // V-017 shipped with wave5; V-014, V-026 and V-027 replaced the list's contents, as rules/index.ts asks.
    expect(RULES_INTRODUCED_HERE).not.toContain("V-017");
    expect(V017.checks?.map((c) => c.id)).toEqual([CODES.EGRESS_LISTED_PEER, CODES.REGION_SWEEP]);
    expect(V017.checks?.find((c) => c.id === CODES.EGRESS_LISTED_PEER)?.needs).toEqual(["flow.egress_peer"]);
  });

  it("runs its fixtures, and the recorded files are the generated ones", () => {
    for (const { path, fixture } of V017_FIXTURES) {
      const r = runFixture(V017, RuleFixture.parse(fixture));
      expect(r.failures, fixture.name).toEqual([]);
      expect(loadRuleFixture(path).name).toBe(fixture.name);
    }
    expect(V017_FIXTURES.map((f) => f.path).sort()).toEqual(
      [...V017.fixtures.positive, ...V017.fixtures.negative, ...V017.fixtures.empty].sort(),
    );
  });
});
