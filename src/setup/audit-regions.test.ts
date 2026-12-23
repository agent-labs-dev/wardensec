import { describe, expect, it } from "vitest";
import { clientShaped } from "./__fixtures__/client-shaped.js";
import { Answers } from "./answers.js";
import { auditOptOutOf, auditOptOutProblem, executeRegionalAudit, regionalAuditIntent } from "./audit-regions.js";
import type { GateClient } from "./gate-client.js";
import { EcsAnswers } from "./hosting.js";

const account = "111122223333";
const enabled = ["us-east-1", "us-west-2", "eu-west-1", "us-west-2"];
const home = "eu-west-1";
const common = {
  region: home,
  zone: "wardensec.example.com",
  whereDnsLives: "elsewhere",
  firstOperatorEmail: "you@example.com",
  stateRetentionDays: "30",
  watchScope: "this-account",
} as const;

describe("regional audit intent", () => {
  it.each(["eks", "ecs"])("declares each other Region for %s", (hosting) => {
    const answers =
      hosting === "ecs"
        ? EcsAnswers.parse({ ...common, v: 3, hosting })
        : Answers.parse({ ...common, v: 2, cluster: "example" });
    const intent = regionalAuditIntent({
      enabled,
      optedOut: auditOptOutOf(answers.auditRegionOptOut),
      home: answers.region,
      account,
      partition: "aws",
    });
    expect(intent.regions.map((row) => row.region)).toEqual(["us-east-1", "us-west-2"]);
    for (const row of intent.regions) {
      expect(row.stack).toBe(`wardensec-member-audit-${row.region}`);
      expect(row.rules.map((rule) => rule.logical_id)).toEqual([
        "TrailForwarder",
        "TrailForwarderEcr",
        "TrailIntegrity",
      ]);
      expect(
        row.rules.every((rule) => rule.target.arn === `arn:aws:events:${home}:${account}:event-bus/wardensec-trail`),
      ).toBe(true);
    }
  });

  it.each(["eks", "ecs"])("leaves a named forwarding opt-out for %s", (hosting) => {
    const input = { ...common, auditRegionOptOut: "us-west-2" };
    const answers =
      hosting === "ecs"
        ? EcsAnswers.parse({ ...input, v: 3, hosting })
        : Answers.parse({ ...input, v: 2, cluster: "example" });
    const optedOut = auditOptOutOf(answers.auditRegionOptOut);
    expect(auditOptOutProblem(optedOut, enabled, home)).toBeNull();
    expect(regionalAuditIntent({ enabled, optedOut, home, account, partition: "aws" })).toMatchObject({
      regions: [{ region: "us-east-1" }],
      opted_out: ["us-west-2"],
    });
    expect(auditOptOutProblem(["eu-north-1"], enabled, home)).toContain("eu-north-1");
  });

  it.each(["eks", "ecs"])("continues after a failed Region on %s", async (hosting) => {
    const intent = regionalAuditIntent({
      enabled,
      optedOut: [],
      home,
      account,
      partition: "aws",
      templateSha256: "a".repeat(64),
    });
    const release = "b".repeat(64);
    const template = "a".repeat(64);
    const target = intent.regions.find((row) => row.region === "us-west-2");
    if (!target) throw new Error("fixture lacks its successful Region");
    const changeSet = `arn:aws:cloudformation:${target.region}:${account}:changeSet/wd-gate-attempt/1`;
    const asked: string[] = [];
    const client: GateClient = clientShaped({
      executor: "gate",
      send(raw) {
        const request = raw as { op: string; region?: string };
        if (request.op === "apply") {
          asked.push("apply");
          return Promise.resolve({ ok: true, op: "apply", change_set_arn: changeSet, stack: target.stack });
        }
        asked.push(request.region ?? "");
        if (request.region === "us-east-1")
          return Promise.resolve({ ok: false, code: "GATE_DRIFT", detail: "A conflicting stack was found." });
        return Promise.resolve({
          ok: true,
          op: "plan",
          plan: {
            v: 1,
            executor: "gate",
            stack: target.stack,
            params: [],
            changes_sha256: "d".repeat(64),
            release_sha256: release,
            plan_sha256: "c".repeat(64),
            refusals: [],
            change_set_arn: changeSet,
            template: { file: target.template, raw_sha256: template, matched: "raw" },
            changes: target.rules.map((rule) => ({
              logical_id: rule.logical_id,
              resource_type: rule.type,
              action: "Add",
              replacement: "False",
            })),
          },
        });
      },
    });
    expect(
      hosting === "ecs"
        ? EcsAnswers.parse({ ...common, v: 3, hosting }).region
        : Answers.parse({ ...common, v: 2, cluster: "example" }).region,
    ).toBe(home);
    expect(await executeRegionalAudit(client, intent, { account, release, partition: "aws" })).toEqual([
      { region: "us-east-1", cause: "GATE_DRIFT" },
      { region: "us-west-2", cause: null },
    ]);
    expect(asked).toEqual(["us-east-1", "us-west-2", "apply"]);
  });
});
