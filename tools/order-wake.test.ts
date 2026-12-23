import { describe, expect, it } from "vitest";
import { TRUST_FUNCTIONS } from "../src/install/contract.js";
import { LANE_UNCARRIED_NAMES, NOISE_NAMES } from "../src/lane/noise.js";
import * as F from "../src/rules/clauses/__fixtures__/trail.js";
import { bundledSources, loadRegistry, templateDigest } from "../src/standing/template-reader.js";
import { SWEEP_TIMEOUT_S } from "../src/verifier/heartbeat.js";
import { ORDERS_HIDDEN_S, ORDERS_POLL_MS } from "../src/verifier/main.js";
import { REWAIT_FOR_MS } from "../src/verifier/standing/step.js";
import { EFFECT_CUTOFF_MS } from "../src/verifier/sweep.js";
import type { CfnObject, CfnValue } from "./cfn.js";
import { extractPolicyDocuments, findPolicyDoc } from "./cfn.js";
import { type Policy, type Statement, statementsOf } from "./defend-iam.js";
import {
  defendOrderPattern,
  envelope,
  forwarderPattern,
  matchesPattern,
  orderRulePattern,
  templateEvents,
} from "./forward-pattern.js";
import { INSTALL_VALUES, loadTemplate, placeholderDoc, TEMPLATES, type Template } from "./policy-docs.js";
import { renderJson } from "./render-placeholders.js";

// The standing orders' event path (U7). The named order rule's pattern is generated from night watch's named clause
// and every bundled template's trigger events, and the Defend stack carries exactly that pattern. Beside its queue the
// rule wakes the orders function (the verifier's zip under index.orders, its role, reserved 1, no retry, a 60 s age)
// and the intake; a flood of wakes pages past 600 an hour.

const SPEC = TEMPLATES.find((t) => t.name === "defend") as Template;
const T = loadTemplate(SPEC) as CfnObject;
const resources = (): Record<string, CfnObject> => (T.Resources ?? {}) as Record<string, CfnObject>;
const props = (id: string): CfnObject => {
  const r = resources()[id];
  if (r === undefined) throw new Error(`no resource ${id}`);
  return (r.Properties ?? {}) as CfnObject;
};
const ref = (name: string): CfnValue => ({ Ref: name });
const verifierPolicy = (): Policy =>
  renderJson(
    placeholderDoc(findPolicyDoc(extractPolicyDocuments(T), "VerifierRole", "Policies[0].PolicyDocument"), SPEC.map),
    INSTALL_VALUES,
    { strict: true },
  ) as Policy;
const statement = (sid: string): Statement | undefined =>
  [...statementsOf(verifierPolicy())].find((s) => s.Sid === sid);
const P = INSTALL_VALUES.P as string;
const HUB = INSTALL_VALUES.HUB_ACCT as string;
const REGION = INSTALL_VALUES.REGION as string;

/** A successful call as the hub bus carries it. */
const call = (eventSource: string, eventName: string, over: F.Raw = {}) =>
  envelope(F.event({ eventSource, eventName, readOnly: false, ...over }));

describe("the order rule's pattern is generated from the templates (U7)", () => {
  it("is the pattern the Defend stack's order rule carries, and the wide rule carries its own", () => {
    expect(props("OrderRule").EventPattern).toEqual(orderRulePattern());
    expect(props("OrderWideRule").EventPattern).toEqual(defendOrderPattern("wide"));
  });

  it("routes every bundled template's trigger event and night watch's key mint, successful calls only", () => {
    const events = templateEvents();
    expect(events.length).toBeGreaterThan(20);
    const rule = props("OrderRule").EventPattern as Record<string, unknown>;
    // Warden's own rule, by the field each call names it with (T6's rule calls route only for those).
    const named = { requestParameters: { name: "wardensec-member-integrity", rule: "wardensec-member-integrity" } };
    for (const e of [...events, { source: "iam.amazonaws.com", name: "CreateAccessKey" }]) {
      expect(matchesPattern(rule, call(e.source, e.name, named)), `${e.source} ${e.name}`).toBe(true);
      // A refused call never wakes anything: any key, even one with no permission, could otherwise buy wakes.
      expect(matchesPattern(rule, call(e.source, e.name, { ...named, errorCode: "AccessDenied" })), e.name).toBe(false);
      // The same name from another service is not the template's event.
      expect(matchesPattern(rule, call("s3.amazonaws.com", e.name)), e.name).toBe(false);
    }
    for (const name of ["GetUser", "ListRoles", "PutObject", "CreateBucket", "DeleteUser"])
      expect(matchesPattern(rule, call("iam.amazonaws.com", name)), name).toBe(false);
  });

  it("routes a rule call only when it names one of Warden's own rules, so anyone else's rules buy no wake", () => {
    const rule = props("OrderRule").EventPattern as Record<string, unknown>;
    for (const name of ["PutRule", "DeleteRule", "DisableRule"]) {
      expect(
        matchesPattern(rule, call("events.amazonaws.com", name, { requestParameters: { name: "team-rule" } })),
      ).toBe(false);
      const own = { requestParameters: { name: "wardensec-member-integrity" } };
      expect(matchesPattern(rule, call("events.amazonaws.com", name, own)), name).toBe(true);
    }
    for (const name of ["PutTargets", "RemoveTargets"]) {
      expect(
        matchesPattern(rule, call("events.amazonaws.com", name, { requestParameters: { rule: "team-rule" } })),
      ).toBe(false);
      // The field PutRule names a rule with does not route a targets call.
      const wrong = { requestParameters: { name: "wardensec-member-integrity", rule: "team-rule" } };
      expect(matchesPattern(rule, call("events.amazonaws.com", name, wrong)), name).toBe(false);
    }
  });

  it("names every template event the forwarder carries, so no order waits on an event that never arrives", () => {
    const fwd = forwarderPattern();
    for (const e of templateEvents()) expect(matchesPattern(fwd, call(e.source, e.name)), e.name).toBe(true);
  });

  it("changes with a template: an event added to a template's trigger is routed, and the stack must follow", () => {
    const added = [...templateEvents(), { source: "iam.amazonaws.com", name: "CreateServiceSpecificCredential" }];
    const wider = orderRulePattern(added);
    expect(wider).not.toEqual(props("OrderRule").EventPattern);
    expect(matchesPattern(wider, call("iam.amazonaws.com", "CreateServiceSpecificCredential"))).toBe(true);
    expect(matchesPattern(orderRulePattern(), call("iam.amazonaws.com", "CreateServiceSpecificCredential"))).toBe(
      false,
    );
  });

  it("refuses a template event the forwarder never carries, a source that is not AWS, and a template that does not read", () => {
    const read = LANE_UNCARRIED_NAMES[0] as string;
    const noise = NOISE_NAMES[0] as string;
    expect(() => orderRulePattern([{ source: "s3.amazonaws.com", name: read }])).toThrow(/never carries/);
    expect(() => orderRulePattern([{ source: "logs.amazonaws.com", name: noise }])).toThrow(/never carries/);
    expect(() => orderRulePattern([{ source: "evil.example.com", name: "CreateUser" }])).toThrow(/not an AWS/);
    const src = bundledSources().find((b) => b.file === "T1-fresh-key.json");
    if (src === undefined) throw new Error("T1 is not bundled");
    const t1 = { ...src, sha256: templateDigest(src.json) ?? "" };
    expect(() => templateEvents(loadRegistry([t1]))).not.toThrow();
    expect(() => templateEvents(loadRegistry([{ ...t1, sha256: "0".repeat(64) }]))).toThrow(/does not read/);
  });
});

describe("the orders function: the order rule's direct wake (U7)", () => {
  it("runs the verifier's signed zip under index.orders, with the verifier's role and environment, reserved 1", () => {
    const p = props("OrdersFunction");
    const v = props("VerifierFunction");
    expect(p.FunctionName).toBe(TRUST_FUNCTIONS.verifier_orders.name);
    expect(p.Timeout).toBe(TRUST_FUNCTIONS.verifier_orders.timeout_s);
    // The sweep's own budget, so its effect cutoff and step reserve hold inside the function's timeout.
    expect(p.Timeout).toBe(SWEEP_TIMEOUT_S);
    expect(p.Handler).toBe("index.orders");
    for (const k of [
      "Runtime",
      "RuntimeManagementConfig",
      "Architectures",
      "MemorySize",
      "Role",
      "CodeSigningConfigArn",
      "ReservedConcurrentExecutions",
      "VpcConfig",
      "Code",
      "Environment",
    ])
      expect(p[k], k).toEqual(v[k]);
    expect(p.ReservedConcurrentExecutions).toEqual({ "Fn::If": ["Reserved", 1, ref("AWS::NoValue")] });
    expect(p.Layers).toBeUndefined();
    expect(props("OrdersVersion").CodeSha256).toEqual(ref("VerifierCodeSha256"));
    expect(props("OrdersVersion").Description).toEqual(props("VerifierVersion").Description);
    expect(props("OrdersAlias")).toMatchObject({
      Name: "live",
      FunctionVersion: { "Fn::GetAtt": ["OrdersVersion", "Version"] },
    });
    expect(props("OrdersLogGroup")).toMatchObject({
      LogGroupName: "/aws/lambda/wardensec-defend-orders",
      RetentionInDays: 400,
    });
  });

  it("is woken only by the order rule, through its alias, with no retry and a 60 s age on both sides", () => {
    const targets = props("OrderRule").Targets as CfnObject[];
    const once = { MaximumRetryAttempts: 0, MaximumEventAgeInSeconds: 60 };
    expect(targets).toEqual([
      { Arn: { "Fn::GetAtt": ["OrderQueue", "Arn"] }, Id: "orders" },
      { Arn: ref("OrdersAlias"), Id: "orders-wake", RetryPolicy: once },
      { Arn: ref("IntakeAlias"), Id: "intake", RetryPolicy: once },
    ]);
    expect(props("OrdersInvokeConfig")).toEqual({ FunctionName: ref("OrdersFunction"), Qualifier: "live", ...once });
    expect(resources().OrdersInvokeConfig?.DependsOn).toBe("OrdersAlias");
    const grants = Object.entries(resources()).filter(
      ([, r]) => r.Type === "AWS::Lambda::Permission" && JSON.stringify(r.Properties).includes("OrdersAlias"),
    );
    expect(grants.map(([id]) => id)).toEqual(["InvokeOrdersByRule"]);
    expect(props("InvokeOrdersByRule")).toEqual({
      FunctionName: ref("OrdersAlias"),
      Action: "lambda:InvokeFunction",
      Principal: "events.amazonaws.com",
      SourceAccount: ref("AWS::AccountId"),
      SourceArn: { "Fn::GetAtt": ["OrderRule", "Arn"] },
    });
    expect(props("InvokeIntakeByOrders")).toMatchObject({
      FunctionName: ref("IntakeAlias"),
      SourceArn: { "Fn::GetAtt": ["OrderRule", "Arn"] },
    });
    // No schedule, queue mapping or other rule wakes it: the one-minute sweep stays the backstop.
    for (const [id, r] of Object.entries(resources()).filter(([, x]) => x.Type === "AWS::Events::Rule"))
      if (id !== "OrderRule") expect(JSON.stringify(r.Properties), id).not.toContain("OrdersAlias");
  });

  it("is held to the verifier role's own deny and log group, and its role grants nothing new", () => {
    const deny = statement("OnlyOwnFunction");
    expect(JSON.stringify(deny?.Condition)).toContain(
      `arn:${P}:lambda:${REGION}:${HUB}:function:wardensec-defend-orders"`,
    );
    expect(statement("OwnLog")?.Resource).toContain(
      `arn:${P}:logs:${REGION}:${HUB}:log-group:/aws/lambda/wardensec-defend-orders:*`,
    );
    // It reads the order queue with the verifier's existing grant: no visibility change, no new action.
    expect(statement("TrailQueue")?.Action).toEqual(["sqs:ReceiveMessage", "sqs:DeleteMessage"]);
  });

  it("pages past 600 wakes an hour, from the rule's own AWS metric", () => {
    const a = props("OrdersWakesAlarm");
    expect(resources().OrdersWakesAlarm?.Metadata).toEqual({ Wardensec: { TrustClass: "aws" } });
    expect(a).toMatchObject({
      AlarmName: "wardensec-defend-orders-wakes",
      Namespace: "AWS/Events",
      MetricName: "MatchedEvents",
      Dimensions: [
        { Name: "EventBusName", Value: "wardensec-trail" },
        { Name: "RuleName", Value: "wardensec-defend-orders-in" },
      ],
      Statistic: "Sum",
      Period: 3600,
      EvaluationPeriods: 1,
      Threshold: 600,
      ComparisonOperator: "GreaterThanThreshold",
    });
    expect(props("OrderRule").Name).toBe("wardensec-defend-orders-in");
  });

  it("fits its long poll and its tries inside the effect cutoff and its hidden time inside its timeout", () => {
    expect(ORDERS_POLL_MS).toBeLessThan(EFFECT_CUTOFF_MS);
    expect(REWAIT_FOR_MS).toBeLessThan(EFFECT_CUTOFF_MS);
    expect(ORDERS_HIDDEN_S).toBe(props("OrdersFunction").Timeout);
  });
});

describe("a change to the orders function's delivery pages (U7)", () => {
  it("is watched by wardensec-watch-defend: a destination added or the age lifted is a Defend change", () => {
    const rule = props("DefendWatcherRule").EventPattern as Record<string, unknown>;
    const change = (eventName: string) => ({
      "detail-type": "AWS API Call via CloudTrail",
      source: "aws.lambda",
      detail: { eventName, requestParameters: { functionName: "wardensec-defend-orders" } },
    });
    for (const name of [
      "PutFunctionEventInvokeConfig",
      "UpdateFunctionEventInvokeConfig20190925",
      "DeleteFunctionEventInvokeConfig",
      "UpdateFunctionCode20150331v2",
    ])
      expect(matchesPattern(rule, change(name)), name).toBe(true);
    expect(matchesPattern(rule, change("GetFunctionEventInvokeConfig"))).toBe(false);
  });
});
