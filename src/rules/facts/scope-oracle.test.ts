import { expect, it } from "vitest";
import { type EventRecord, sevRank } from "../../model/index.js";
import { ACCOUNT, baseInput, OTHER_ACCOUNT, REGION, REGION2, receipt } from "../__fixtures__/estate.js";
import { gradeCases } from "../__fixtures__/grade-cases.js";
import { groupedBursts } from "../__fixtures__/grouped-bursts.js";
import { kms, PLAIN_KEY_H, probeEstate } from "../__fixtures__/V-005.js";
import { call, computeHistory, warmCompute } from "../__fixtures__/V-026.js";
import { bucketRecord, cdnStatement, v037Input, writeStatement } from "../__fixtures__/V-037.js";
import { ALICE_H, destinationHistory, historyAggregates, stolenKeyEstate } from "../__fixtures__/V-043.js";
import { V026 } from "../core/V-026.js";
import { V043 } from "../core/V-043.js";
import { V005 } from "../crypto/V-005.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { TITLES, V037 } from "../edge/V-037.js";
import { runEngine } from "../engine.js";
import { RULES } from "../index.js";
import type { Rule } from "../types.js";

function finding(rule: Rule, input: RuleCtxInput, check: string) {
  const out = runEngine([rule], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings.find((f) => f.facts.code === check || f.facts.check === check);
}

const coverage = {
  regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
  receipts: [...(baseInput().receipts ?? []), receipt("cloudtrail-events", { region: REGION2 })],
};

it("grades eleven distinct public key requests from one caller across two Regions", () => {
  const events = probeEstate()
    .events.filter((e) => e.event_name === "GetPublicKey")
    .map((e, i) => ({ ...e, region: i < 6 ? REGION : REGION2 }));
  const row = finding(V005, baseInput({ ...coverage, events }), "KEY_ENUMERATION");
  expect(row).toMatchObject({ severity: { floor: "high" }, facts: { keys: 11, region_1: REGION, region_2: REGION2 } });
  expect(
    new Set(
      row?.evidence.filter((c) => c.fields.includes("region")).map((c) => events.find((e) => e.tid === c.ref)?.region),
    ),
  ).toEqual(new Set([REGION, REGION2]));
});

it("preserves the unscoped refusal burst grade at every partition of twenty-one calls", () => {
  const events = Array.from({ length: 21 }, () => kms("Sign", PLAIN_KEY_H, { error_code: "AccessDenied" }));
  for (const split of [10, ...Array.from({ length: 22 }, (_, i) => i).filter((i) => i !== 10)]) {
    const partition = events.map((e, i) => ({ ...e, region: i < split ? REGION : REGION2 }));
    const row = finding(V005, baseInput({ ...coverage, events: partition }), "SIGN_REFUSED_BURST");
    expect(row?.severity.floor).toBe("high");
    expect(row?.facts.calls).toBe(21);
    expect(row?.region).toBeUndefined();
    expect(
      Object.values(row?.facts ?? {})
        .filter((v) => v === REGION || v === REGION2)
        .sort(),
    ).toEqual([...new Set(partition.map((e) => e.region))].sort());
  }
  const below = (events: EventRecord[]) => finding(V005, baseInput({ ...coverage, events }), "SIGN_REFUSED_BURST");
  expect(below(events.slice(1))).toBeUndefined();
  expect(
    below([...events.slice(1), kms("Sign", PLAIN_KEY_H, { account: OTHER_ACCOUNT, error_code: "AccessDenied" })]),
  ).toBeUndefined();
});

it("preserves the unscoped Critical grade for a successful root request across maturity and event order", () => {
  const success = call("ec2", "RequestSpotFleet", { type: "Root" });
  const refusal = call("ec2", "RequestSpotFleet", { error_code: "AccessDenied", region: REGION2 });
  for (const mature of [[], [REGION], [REGION2], [REGION, REGION2]]) {
    const scopes = Object.fromEntries(
      Object.entries(computeHistory(REGION2)).filter(([k]) => mature.includes(k.slice(ACCOUNT.length + 1))),
    );
    for (const events of [
      [success, refusal],
      [refusal, success],
    ]) {
      const row = finding(
        V026,
        baseInput({ ...coverage, scoped_history: scopes, aggregates: warmCompute(10), events }),
        "FLEET_REQUEST_NEW",
      );
      expect(row?.severity.floor).toBe("critical");
      expect(row?.facts.baseline_days).toBe(mature.length ? 10 : 0);
    }
  }
});

it("preserves destination novelty with readable history and suppresses a previously visited destination after history loss", () => {
  for (const visited of [false, true]) {
    const history = historyAggregates();
    const dest = destinationHistory(history);
    if (visited)
      for (const aggregates of [history, dest]) {
        for (const day of Object.values(aggregates.daily)) day.principal_regions[`${ALICE_H}|${REGION2}`] = 1;
      }
    const inputs = visited ? [dest, undefined] : [dest];
    for (const available of inputs) {
      const input = {
        ...stolenKeyEstate(),
        aggregates: history,
        scoped_history: {
          [`${ACCOUNT}|${REGION}`]: historyAggregates(),
          ...(available ? { [`${ACCOUNT}|${REGION2}`]: available } : {}),
        },
      };
      expect(finding(V043, input, "NEW_REGION")?.severity.floor).toBe(visited ? undefined : "low");
    }
  }
});

it("preserves the outside write grade for each surviving action and clears exposure only for a full Deny", () => {
  const allow = writeStatement({ account: OTHER_ACCOUNT });
  for (const field of ["Action", "NotAction"]) {
    for (const patterns of [["s3:*"], ["s3:GetObject"], ["s3:DeleteObject"], ["s3:Put*"]]) {
      const deny = { ...allow };
      delete deny.Action;
      deny.Effect = "Deny";
      deny[field] = patterns;
      const matches = patterns[0] === "s3:*" ? 2 : patterns[0] === "s3:GetObject" ? 0 : 1;
      const survives = field === "Action" ? matches < 2 : matches > 0;
      const row = finding(
        V037,
        v037Input([bucketRecord("site", { statements: [cdnStatement(), allow, deny] })]),
        "origin_writable",
      );
      expect(row).toBeDefined();
      expect(sevRank(row?.severity.floor ?? "info")).toBeGreaterThanOrEqual(sevRank("high"));
      expect(row?.exposure.external_principal).toBe(survives);
    }
  }
});

it.each([
  ["account-deny", false],
  ["except-other", false],
  ["except-role", false],
  ["except-role-documented", true],
  ["conditional-second", false],
] as const)("explains effective origin writes for %s", (scenario, survives) => {
  const name = `a role write grant with ${scenario}`;
  const entry = gradeCases.find((row) => row.rule.id === "V-037" && row.name === name);
  if (!entry) throw Error(name);
  const row = finding(V037, entry.input(), "origin_writable");
  expect(row?.exposure.external_principal).toBe(survives);
  expect(row?.coverage_note?.includes("Every granted outside write is denied") ?? false).toBe(
    ["account-deny", "except-other"].includes(scenario),
  );
  if (scenario === "except-role") {
    // A NotPrincipal Deny naming only the role may deny its sessions (AWS's NotPrincipal reference).
    expect(row?.title).toBe("CDN origin bucket could accept writes from outside the environment");
    expect(row?.coverage_note).toBe(
      `Write may be possible: a Deny excepting the granted role of account ${OTHER_ACCOUNT} does not name the ARN of the account, so AWS may deny it too.`,
    );
  }
  if (scenario === "except-role-documented") expect(row?.title).toBe(TITLES.ORIGIN_WRITABLE);
  if (scenario === "conditional-second") {
    expect(row?.title).toBe("CDN origin bucket could accept writes from outside the environment");
    expect(row?.coverage_note).toMatch(
      /Write may be possible: unresolved condition for grantee \d{12} \([0-9a-f]+\), s3:PutObject, s3:DeleteObject\. Keys: aws:SourceIp\./,
    );
    expect(row?.facts.outside_account).toBe(false);
    expect(row?.evidence[0]?.fields).toEqual(
      expect.arrayContaining([
        "material.Policy.Statement[3].Principal",
        "material.Policy.Statement[3].Action",
        "material.Policy.Statement[3].Condition",
      ]),
    );
  }
});

it.each(groupedBursts)("$id preserves $name", ({ id, code, floor, input }) => {
  const rule = RULES.find((r) => r.id === id);
  if (!rule) throw Error(id);
  const out = runEngine([rule], buildRuleCtx(RuleCtxInput.parse(input())), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  expect(out.findings.some((f) => f.facts.code === code && sevRank(f.severity.floor) >= sevRank(floor))).toBe(true);
});

it.each(["outside", "everyone"] as const)(
  "leaves every exposure and write flag false for an unresolved %s grant",
  (grantee) => {
    const allow = writeStatement(grantee === "everyone" ? "any" : { account: OTHER_ACCOUNT }, [
      { op: "IpAddress", key: "aws:SourceIp", values: ["unread"] },
    ]);
    const row = finding(
      V037,
      v037Input([bucketRecord("site", { statements: [cdnStatement(), allow] })]),
      "origin_writable",
    );
    expect(row?.exposure).toMatchObject({ external_principal: false, internet: false });
    expect(row?.facts).toMatchObject({ everyone: false, outside_account: false });
    expect(row?.title).toBe("CDN origin bucket could accept writes from outside the environment");
    expect(row?.coverage_note).toContain("Keys: aws:SourceIp.");
  },
);
