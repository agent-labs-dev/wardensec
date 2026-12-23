import { describe, expect, it } from "vitest";
import { DEFEND_ACT, envelope, LOOKALIKES, NON_PROOF, PROOF_GOLDENS } from "../__fixtures__/anchor-events.js";
import { eventMatches } from "../__fixtures__/anchor-match.js";
import { D4_ACTIONS } from "../actions.js";
import { ADMIN, evaluate, type PolicyDoc, type Request } from "../policy-eval.js";
import { STATE_TABLE_ENV } from "../runner/lambda.js";
import { moduleSentinelPattern, moduleSentinelPatternJson, sentinelPattern } from "../sentinel.js";
import { readEvent } from "../stop-fn.js";
import { MODULE_TAG_VALUE, moduleNames, STOP_FUNCTION, STOP_ROLE, STOP_SCHEDULE_ROLE } from "./names.js";
import { IAM_WRITES } from "./run-session.js";
import {
  CONSOLE_ROLE,
  HUB_ENV,
  MODULE_PRINCIPALS,
  SENTINEL_INPUT,
  SENTINEL_REASON,
  STOP_ZIP,
  schedulePolicy,
  scheduleTrust,
  stopEscapes,
  stopPolicy,
  stopTrust,
} from "./stop.js";
import { renderModule, resolveModule } from "./template.js";
import { trustAdmits } from "./trust.js";

type Res = { Type: string; DependsOn?: string[]; Properties: Record<string, unknown> };

const HUB = "111111111111";
const REGION = "eu-west-1";
const n = moduleNames(HUB, REGION);
const R = (resolveModule(renderModule(), HUB, REGION) as { Resources: Record<string, Res> }).Resources;
const prop = (id: string, k: string): unknown => R[id]?.Properties[k];

describe("R6 Proof-Stop's role", () => {
  const p = stopPolicy(n);
  const ask = (docs: PolicyDoc[], r: Request) => evaluate({ identity: docs, boundary: null }, r);

  for (const e of stopEscapes(n)) {
    it(`${e.want === "allow" ? "may" : "may not"}: ${e.name}`, () => {
      if (e.want === "allow") {
        expect(ask([p], e.request)).toBe("allow");
      } else {
        expect(ask([p], e.request)).toBe("explicit_deny");
        expect(ask([p, ADMIN], e.request)).toBe("explicit_deny");
      }
    });
  }

  it("writes nothing outside /wardensec-proof/, the proof cluster and the state table, whatever is attached beside it", () => {
    const real = [
      `arn:aws:iam::${HUB}:role/app-deploy`,
      `arn:aws:iam::${HUB}:user/alice`,
      `arn:aws:iam::${HUB}:role/wardensec-proofs/foothold-abc123-1`,
      `arn:aws:s3:::payments/x`,
      `arn:aws:ecs:${REGION}:${HUB}:task/payments/0123456789abcdef0123456789abcdef`,
      `arn:aws:dynamodb:${REGION}:${HUB}:table/payments`,
      `arn:aws:lambda:${REGION}:${HUB}:function:payments`,
    ];
    const writes = [
      ...D4_ACTIONS,
      ...IAM_WRITES.map((w) => w.replace("*", "RolePolicy")),
      "iam:PutUserPolicy",
      "iam:UpdateAccessKey",
      "ecs:StopTask",
      "eks:DeleteAccessEntry",
      "dynamodb:PutItem",
      "sts:AssumeRole",
    ];
    const missed: string[] = [];
    for (const resource of real)
      for (const action of writes)
        for (const docs of [[p], [p, ADMIN]])
          if (ask(docs, { action, resource }) !== "explicit_deny") missed.push(`${action} ${resource}`);
    expect(missed).toEqual([]);
  });

  it("never fences a module principal, in any account", () => {
    for (const m of MODULE_PRINCIPALS)
      for (const a of [HUB, "222233334444"])
        for (const action of ["iam:PutRolePolicy", "iam:PutUserPolicy", "iam:UpdateAccessKey"])
          expect(ask([p, ADMIN], { action, resource: `arn:aws:iam::${a}:role/wardensec-proof/${m}` }), m).toBe(
            "explicit_deny",
          );
    expect(MODULE_PRINCIPALS).toEqual(expect.arrayContaining([STOP_ROLE, STOP_SCHEDULE_ROLE, "Proof-RunSession"]));
  });

  it("is trusted by Lambda in the hub only", () => {
    const t = stopTrust(n);
    const lambda = { principal: "lambda.amazonaws.com", kind: "Service" as const };
    expect(trustAdmits(t, lambda, "sts:AssumeRole", { "aws:SourceAccount": HUB })).toBe(true);
    expect(trustAdmits(t, lambda, "sts:AssumeRole", { "aws:SourceAccount": "999999999999" })).toBe(false);
    expect(trustAdmits(t, lambda, "sts:AssumeRole")).toBe(false);
    expect(trustAdmits(t, { principal: n.runSessionRoleArn, kind: "AWS" }, "sts:AssumeRole")).toBe(false);
    expect(
      trustAdmits(t, { principal: "scheduler.amazonaws.com", kind: "Service" }, "sts:AssumeRole", {
        "aws:SourceAccount": HUB,
      }),
    ).toBe(false);
  });
});

describe("the window one-shot's Scheduler role", () => {
  const p = schedulePolicy(n);
  it("invokes Proof-Stop and nothing else", () => {
    const ask = (action: string, resource: string) =>
      evaluate({ identity: [p, ADMIN], boundary: null }, { action, resource });
    expect(
      evaluate({ identity: [p], boundary: null }, { action: "lambda:InvokeFunction", resource: n.stopFunctionArn }),
    ).toBe("allow");
    expect(ask("lambda:InvokeFunction", n.functionArn)).toBe("explicit_deny");
    expect(ask("lambda:InvokeFunction", `${n.stopFunctionArn}:1`)).toBe("explicit_deny");
    expect(ask("lambda:UpdateFunctionCode", n.stopFunctionArn)).toBe("explicit_deny");
    expect(ask("iam:PutRolePolicy", `arn:aws:iam::${HUB}:role/wardensec-proof/foothold-abc123-1`)).toBe(
      "explicit_deny",
    );
  });
  it("is trusted by Scheduler in the hub only", () => {
    const s = { principal: "scheduler.amazonaws.com", kind: "Service" as const };
    expect(trustAdmits(scheduleTrust(n), s, "sts:AssumeRole", { "aws:SourceAccount": HUB })).toBe(true);
    expect(trustAdmits(scheduleTrust(n), s, "sts:AssumeRole", { "aws:SourceAccount": "999999999999" })).toBe(false);
  });
});

describe("R6 in the module template", () => {
  it("gives the stop its role, trust and policy, under the proof path with the module tag", () => {
    expect(prop("ProofStopRole", "RoleName")).toBe(STOP_ROLE);
    expect(prop("ProofStopRole", "Path")).toBe("/wardensec-proof/");
    expect(prop("ProofStopRole", "AssumeRolePolicyDocument")).toEqual(stopTrust(n));
    expect(prop("ProofStopRole", "Policies")).toEqual([{ PolicyName: "stop", PolicyDocument: stopPolicy(n) }]);
    expect(prop("ProofStopScheduleRole", "AssumeRolePolicyDocument")).toEqual(scheduleTrust(n));
    expect(prop("ProofStopScheduleRole", "Policies")).toEqual([
      { PolicyName: "invoke-stop", PolicyDocument: schedulePolicy(n) },
    ]);
    for (const id of ["ProofStopRole", "ProofStopScheduleRole"])
      expect(prop(id, "Tags")).toEqual([{ Key: "wardensec-proof", Value: MODULE_TAG_VALUE }]);
  });

  it("runs the release's stop zip with the state table and the hub named", () => {
    expect(prop("ProofStopFunction", "FunctionName")).toBe(STOP_FUNCTION);
    expect(prop("ProofStopFunction", "Role")).toEqual({ "Fn::GetAtt": ["ProofStopRole", "Arn"] });
    expect(prop("ProofStopFunction", "Code")).toEqual({
      S3Bucket: { Ref: "ReleaseBucket" },
      S3Key: `releases/\${Release}/${STOP_ZIP}`,
      S3ObjectVersion: { Ref: "StopCodeVersion" },
    });
    expect(prop("ProofStopFunction", "Environment")).toEqual({
      Variables: { [STATE_TABLE_ENV]: { Ref: "ProofStateTable" }, [HUB_ENV]: HUB },
    });
    expect(n.stopFunctionArn).toBe(`arn:aws:lambda:${REGION}:${HUB}:function:${STOP_FUNCTION}`);
  });

  it("lets only the sentinel rule, the console and the hub operator invoke the stop", () => {
    const perms = Object.entries(R).filter(([, r]) => r.Type === "AWS::Lambda::Permission");
    expect(perms.map(([, r]) => r.Properties.Principal)).toEqual([
      "events.amazonaws.com",
      `arn:aws:iam::${HUB}:role/${CONSOLE_ROLE}`,
      `arn:aws:iam::${HUB}:role/\${OperatorRoleName}`,
    ]);
    for (const [, r] of perms) {
      expect(r.Properties.FunctionName).toEqual({ Ref: "ProofStopFunction" });
      expect(r.Properties.Action).toBe("lambda:InvokeFunction");
    }
    expect(prop("ProofStopFromSentinel", "SourceArn")).toEqual({ "Fn::GetAtt": ["ProofSentinelRule", "Arn"] });
    expect(prop("ProofStopFromSentinel", "SourceAccount")).toBe(HUB);
  });
});

describe("the sentinel rule", () => {
  const rule = R.ProofSentinelRule as Res;
  const pattern = JSON.parse(JSON.stringify(rule.Properties.EventPattern));

  it("carries the pattern sentinel.ts renders, byte for byte", () => {
    expect(JSON.stringify(rule.Properties.EventPattern)).toBe(moduleSentinelPatternJson());
    expect(pattern).toEqual(moduleSentinelPattern());
    // The same three clauses as a run's own sentinel; only the source identity clause is any run's.
    const run = sentinelPattern("abc123def") as { detail: { $or: unknown[] } };
    const mod = moduleSentinelPattern() as { detail: { $or: unknown[] } };
    expect(mod.detail.$or.slice(0, 2)).toEqual(run.detail.$or.slice(0, 2));
    expect(mod.detail.$or[2]).toEqual({ userIdentity: { sessionContext: { sourceIdentity: [{ prefix: "wdp-" }] } } });
  });

  it("matches every foothold class's golden event", () => {
    for (const [name, rec] of Object.entries(PROOF_GOLDENS))
      expect(eventMatches(pattern, envelope(rec)), name).toBe(true);
  });

  it("matches no event of a principal that is not a proof principal", () => {
    const { otherRunSource, ...rest } = LOOKALIKES;
    for (const [name, rec] of Object.entries({ NON_PROOF, DEFEND_ACT, ...rest }))
      expect(eventMatches(pattern, envelope(rec)), name).toBe(false);
    // A session carrying a run's source identity is one: a proof session that chained into a real role keeps it.
    expect(eventMatches(pattern, envelope(otherRunSource))).toBe(true);
  });

  it("matches no read and no refused call", () => {
    const g = PROOF_GOLDENS.F2_HUMAN;
    expect(eventMatches(pattern, envelope({ ...g, readOnly: true }))).toBe(false);
    expect(eventMatches(pattern, envelope({ ...g, errorCode: "AccessDenied" }))).toBe(false);
  });

  it("targets Proof-Stop with the record and a SAFETY BREACH reason Proof-Stop reads", () => {
    const targets = rule.Properties.Targets as { Arn: unknown; InputTransformer: typeof SENTINEL_INPUT }[];
    expect(targets).toHaveLength(1);
    expect(targets[0]?.Arn).toEqual({ "Fn::GetAtt": ["ProofStopFunction", "Arn"] });
    const t = targets[0]?.InputTransformer as typeof SENTINEL_INPUT;
    expect(t).toEqual(SENTINEL_INPUT);
    // What EventBridge hands the function: the template with the event's detail in place.
    const ev = envelope(PROOF_GOLDENS.F4_LEAKED_KEY) as { detail: unknown };
    const input = JSON.parse(t.InputTemplate.replace("<record>", JSON.stringify(ev.detail)));
    expect(readEvent(input)).toEqual({ record: ev.detail, reason: SENTINEL_REASON });
    expect(SENTINEL_REASON.startsWith("SAFETY BREACH")).toBe(true);
  });
});
