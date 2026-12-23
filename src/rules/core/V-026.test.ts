import { describe, expect, it } from "vitest";
import { EVENT_FAMILIES, Finding as FindingSchema, familyOf } from "../../model/index.js";
import {
  ACCOUNT,
  regionalInput as baseInput,
  healthyReceipts,
  OTHER_ACCOUNT,
  REGION,
  receipt,
} from "../__fixtures__/estate.js";
import {
  aiEstate,
  call,
  gpuEstate,
  mailEstate,
  OUTSIDER_H,
  runInstances,
  STOLEN_H,
  TRAINER_H,
  v026Fixtures,
  warmCompute,
} from "../__fixtures__/V-026.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, RuleFixture, runFixture } from "../fixtures.js";
import { RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { baselineOf, CHECKS, CODES, REFUSED_TITLES, TITLES, V026, WARM_DAYS } from "./V-026.js";

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput(input)));
  const out = runEngine([V026], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

const byCode = <T extends { facts: Record<string, unknown> }>(fs: readonly T[], code: string): T | undefined =>
  fs.find((f) => f.facts.code === code);

describe("V-026 Compute and AI hijack", () => {
  it("satisfies the rule contract and its catalog row; one check per code, each needing only its own names", () => {
    expect(ruleContractViolations(V026)).toEqual([]);
    expect(catalogMismatches(V026, catalogEntry(loadCatalog(), "V-026"))).toEqual([]);
    // V-026 shipped on main; V-045, new since, replaced the list's contents as rules/index.ts asks.
    expect(RULES_INTRODUCED_HERE).not.toContain("V-026");
    expect(CHECKS.map((c) => c.id)).toEqual(CODES);
    expect(CHECKS.flatMap((c) => c.titles ?? [])).toEqual(
      CODES.flatMap((code) => [TITLES[code], REFUSED_TITLES[code]]),
    );
    const names = CHECKS.flatMap((c) => c.needs.map((n) => n.slice("ev:compute/".length)));
    expect([...names].sort()).toEqual([...EVENT_FAMILIES.compute].sort());
    expect(V026.eventWatch).toEqual([...EVENT_FAMILIES.compute]);
  });

  it("files every compute name under its own service, so a GameLift fleet is never an EC2 one", () => {
    expect(familyOf("ec2.amazonaws.com", "CreateFleet")).toBe("compute");
    expect(familyOf("gamelift.amazonaws.com", "CreateFleet")).toBeUndefined();
    expect(familyOf("bedrock.amazonaws.com", "DeleteGuardrail")).toBe("compute");
    expect(familyOf("ses.amazonaws.com", "PutAccountDetails")).toBe("compute");
  });

  it("keeps model calls outside the lookup sweep and a warmed access baseline", () => {
    const names = [
      "InvokeModel",
      "InvokeModelWithResponseStream",
      "InvokeModelWithBidirectionalStream",
      "Converse",
      "ConverseStream",
    ];
    for (const name of names) expect(familyOf("bedrock.amazonaws.com", name)).toBeUndefined();
    const events = names.map((name) => call("bedrock", name));
    expect(run({ aggregates: warmCompute(10), events }).findings).toEqual([]);
  });

  it("GPUs from a principal that never launched them, in two regions, are CRITICAL; one row per principal", () => {
    const out = run(gpuEstate());
    expect(out.findings.map((f) => f.facts.code).sort()).toEqual(["FLEET_REQUEST_NEW", "GPU_LAUNCH_NEW"]);
    for (const f of out.findings) {
      expect(FindingSchema.safeParse(f).success).toBe(true);
      expect(f.mode).toBe("behavioral");
      expect(f.state).toBe("NEW");
      expect(f.facts.principal_h).toBe(STOLEN_H);
      expect(f.attack.sources).toEqual(["aws CP-02"]);
    }
    const gpu = byCode(out.findings, "GPU_LAUNCH_NEW");
    expect(gpu?.severity.floor).toBe("critical");
    expect(gpu?.facts).toMatchObject({ calls: 3, denied: 1, regions: 2, instance_types: 2, baseline_days: 10 });
    // No instance type, model or identity is a fact: counts, enums and keyed hashes only (I5).
    expect(JSON.stringify(out.findings)).not.toContain("p4d");
    expect(byCode(out.findings, "FLEET_REQUEST_NEW")?.severity.floor).toBe("high");
  });

  it("only denied launches stay HIGH: an attempt is not a success", () => {
    const out = run({
      ...gpuEstate(),
      events: [
        runInstances("p5.48xlarge", { error_code: "VcpuLimitExceeded" }),
        runInstances("p5.48xlarge", { region: "eu-west-1", error_code: "VcpuLimitExceeded" }),
      ],
    });
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]?.severity.floor).toBe("high");
    expect(out.findings[0]?.facts).toMatchObject({ denied: 2, regions: 2 });
  });

  it("the principal's usual type and region is known, a new region for it is not", () => {
    const usual = run({
      aggregates: warmCompute(10),
      events: [runInstances("p4d.24xlarge", { principal_h: TRAINER_H })],
    });
    expect(usual.findings).toEqual([]);
    const moved = run({
      ...gpuEstate(),
      events: [runInstances("p4d.24xlarge", { principal_h: TRAINER_H, region: "eu-west-1" })],
    });
    expect(moved.findings.map((f) => f.facts.code)).toEqual(["GPU_LAUNCH_NEW"]);
  });

  it("an outside principal opening model access and cutting the invocation log is CRITICAL twice", () => {
    const out = run(aiEstate());
    const access = byCode(out.findings, "MODEL_ACCESS_NEW");
    const cut = byCode(out.findings, "AI_CONTROLS_REMOVED");
    expect(access).toMatchObject({ mode: "behavioral", severity: { floor: "critical" } });
    expect(access?.facts).toMatchObject({ principal_h: OUTSIDER_H, calls: 2, outside_org: true });
    expect(cut).toMatchObject({ mode: "log", severity: { floor: "critical" }, attack: { sources: ["aws CP-03"] } });
    // A log check has no baseline to be learning against.
    expect(cut?.facts.learning).toBeUndefined();
    // The trainer's routine Bedrock agreement and training job are silent; its first notebook is HIGH.
    expect(byCode(out.findings, "ML_COMPUTE_NEW")).toMatchObject({ severity: { floor: "high" } });
    expect(out.findings).toHaveLength(3);
  });

  it("removing the invocation log is judged even from a principal the baseline knows", () => {
    const out = run({
      aggregates: warmCompute(10),
      events: [call("bedrock", "DeleteGuardrail", { principal_h: TRAINER_H, ip_class: "org_egress" })],
    });
    expect(out.findings.map((f) => [f.facts.code, f.severity.floor])).toEqual([["AI_CONTROLS_REMOVED", "high"]]);
  });

  it("below WARM_DAYS of history a behavioral finding is LEARNING; turning sending off is silent", () => {
    const out = run(mailEstate());
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]).toMatchObject({
      state: "LEARNING",
      facts: { code: "MAIL_SENDING_NEW", calls: 2, baseline_days: 2, learning: true },
      attack: { sources: ["aws PS-08"] },
    });
  });

  it("counts only days on which the compute family was read in that account as baseline", () => {
    const aggs = warmCompute(WARM_DAYS + 3);
    expect(baselineOf(aggs, "2026-09-08T06:00:00Z", ACCOUNT, REGION).days).toBe(WARM_DAYS + 3);
    expect(baselineOf(aggs, "2026-09-08T06:00:00Z", OTHER_ACCOUNT, REGION).days).toBe(0);
    for (const day of Object.values(aggs.daily)) day.drained = {};
    expect(baselineOf(aggs, "2026-09-08T06:00:00Z", ACCOUNT, REGION)).toMatchObject({ days: 0 });
  });

  it("a compute name the events read did not drain holds its check UNOBSERVED; the other checks still run", () => {
    const out = run({
      ...aiEstate(),
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
        receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
      ],
    });
    expect(out.findings).toEqual([]);
    expect(out.unobserved.some((u) => u.rule_id === "V-026")).toBe(true);
  });

  it("ships fixtures that hold, and the scenario file lists exactly the paths the rule declares", () => {
    const declared = [...V026.fixtures.positive, ...V026.fixtures.negative, ...V026.fixtures.empty].sort();
    const files = v026Fixtures();
    expect(files.map((f) => f.path).sort()).toEqual(declared);
    for (const { path, fixture } of files) {
      expect(runFixture(V026, RuleFixture.parse(fixture)).failures, path).toEqual([]);
      expect(runFixture(V026, loadRuleFixture(path)).failures, path).toEqual([]);
    }
  });
});

it.each([
  ["GPU_LAUNCH_NEW", () => runInstances("g5.xlarge")],
  ["FLEET_REQUEST_NEW", () => call("ec2", "RequestSpotFleet")],
  ["ML_COMPUTE_NEW", () => call("sagemaker", "CreateTrainingJob")],
  ["MODEL_ACCESS_NEW", () => call("bedrock", "CreateFoundationModelAgreement")],
  ["AI_CONTROLS_REMOVED", () => call("bedrock", "DeleteGuardrail")],
  ["MAIL_SENDING_NEW", () => call("ses", "VerifyEmailIdentity")],
] as const)("ties the title and the cited responses to the outcome of %s", (code, make) => {
  const success = make();
  const refused = { ...make(), error_code: "AccessDenied" };
  for (const events of [[success], [refused], [refused, success]]) {
    const row = byCode(run({ events }).findings, code);
    expect(row?.title).toBe(events.includes(success) ? TITLES[code] : REFUSED_TITLES[code]);
    expect(row?.evidence.map((c) => c.ref)).toEqual(
      events.includes(success)
        ? [success.tid, ...events.filter((e) => e !== success).map((e) => e.tid)]
        : [refused.tid],
    );
  }
});
