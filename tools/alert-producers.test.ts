import { readdirSync, readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { whySentence } from "../src/footprint/why.js";
import { noticeAlarms } from "../src/notify/alert-publishes.js";
import { pageTextProblems } from "../src/obs/alert-budget.js";
import { pagerWatchers } from "../src/run/native-alerts.js";
import { type CfnObject, parseTemplate } from "./cfn.js";
import { type InputTransformer, renderInput } from "./event-match.js";
import { allLambdaFacts, evaluate, LOG_WRITE_ACTIONS, logGroupArn } from "./lambda-grants.js";

function resources(name: string) {
  const t = parseTemplate(
    readFileSync(new URL(`../infra/cloudformation/wardensec-${name}.yaml`, import.meta.url), "utf8"),
  );
  return t.Resources as Record<string, CfnObject>;
}
const hub = resources("hub");
const edge = resources("edge");
const props = (r: CfnObject | undefined) => r?.Properties as CfnObject;
const templates = { hub, "hub-global": resources("hub-global"), edge };

it("matches each single SNS watcher to its metric, region, bus and actionable message", () => {
  const expected = [];
  for (const [template, rs] of Object.entries(templates)) {
    for (const [id, r] of Object.entries(rs)) {
      if (r.Type !== "AWS::Events::Rule") continue;
      const p = props(r);
      const targets = p.Targets as CfnObject[];
      for (const target of targets) {
        if (!/sns:|PagerTopic|EdgeTopic|NoticeTopic/.test(JSON.stringify(target.Arn))) continue;
        expect(targets, id).toHaveLength(1);
        expect(target.Id, id).toBe("pager");
        const text = renderInput(target.InputTransformer as unknown as InputTransformer, {});
        expect(text, id).toMatch(/^(Warden|Notice): .+ Next: /);
        expect(pageTextProblems(text), id).toEqual([]);
        expected.push({
          name: p.Name,
          region: template === "hub-global" ? "us-east-1" : "eu-west-1",
          trail: p.EventBusName === "wardensec-trail",
        });
      }
    }
  }
  const actual = pagerWatchers("state", "eu-west-1");
  expect(expected.length).toBeGreaterThan(30);
  expect(actual).toHaveLength(expected.length);
  expect(actual).toEqual(expect.arrayContaining(expected));
});

it("labels unrelated StackSet calls as administrator changes distinct from every health alarm", () => {
  const target = (props(hub.StackSetWatcherRule).Targets as CfnObject[])[0];
  const text = renderInput(target?.InputTransformer as unknown as InputTransformer, {
    detail: { eventName: "UpdateStackSet", requestParameters: { stackSetName: "unrelated" } },
  });
  expect(text).toMatch(/^Warden: watch-stacksets\. Administrator change: .*unrelated StackSet/);
  const notices = [];
  for (const rs of Object.values(templates))
    for (const r of Object.values(rs)) {
      if (r.Type !== "AWS::CloudWatch::Alarm") continue;
      const p = props(r);
      expect(JSON.stringify([p.AlarmName, p.AlarmDescription])).not.toMatch(/administrator change/i);
      if (JSON.stringify(p.AlarmActions)?.includes("NoticeTopic")) notices.push(p.AlarmName);
    }
  expect(notices.sort()).toEqual([...noticeAlarms].sort());
});

it("keeps the listener headers on redirects, authentication, errors and sign-out, protecting fixed HTML without replacing nonces", () => {
  const headers = (r: CfnObject | undefined) =>
    Object.fromEntries((props(r).ListenerAttributes as CfnObject[]).map((a) => [a.Key, a.Value]));
  expect(props(edge.HttpListener).DefaultActions).toMatchObject([
    { Type: "redirect", RedirectConfig: { Protocol: "HTTPS", StatusCode: "HTTP_301" } },
  ]);
  expect(headers(edge.HttpListener)).toEqual({
    "routing.http.response.strict_transport_security.header_value": "max-age=31536000",
    "routing.http.response.x_frame_options.header_value": "DENY",
    "routing.http.response.x_content_type_options.header_value": "nosniff",
    "routing.http.response.content_security_policy.header_value":
      "default-src 'none'; base-uri 'none'; form-action 'none'",
  });
  expect(props(edge.HttpsListener).DefaultActions).toMatchObject([
    { Type: "fixed-response", FixedResponseConfig: { StatusCode: "404" } },
  ]);
  expect(headers(edge.HttpsListener)).toMatchObject({
    "routing.http.response.strict_transport_security.header_value": "max-age=31536000",
    "routing.http.response.x_frame_options.header_value": "DENY",
    "routing.http.response.x_content_type_options.header_value": "nosniff",
  });
  expect(JSON.stringify(headers(edge.HttpsListener))).not.toMatch(/referrer_policy|content_security_policy/);
  expect(JSON.stringify(props(edge.ConsoleRule).Actions)).toContain("authenticate-cognito");
  for (const [id, r] of Object.entries(edge)) {
    if (r.Type !== "AWS::ElasticLoadBalancingV2::ListenerRule") continue;
    expect(props(r).ListenerArn, id).toEqual({ Ref: "HttpsListener" });
  }
  const pages: string[] = [];
  function inspect(value: unknown, id: string) {
    if (!value || typeof value !== "object") return;
    if ("FixedResponseConfig" in value) {
      const fixed = value.FixedResponseConfig as CfnObject;
      expect(Object.keys(fixed).sort(), id).toEqual(["ContentType", "MessageBody", "StatusCode"]);
      expect(fixed.StatusCode, id).toMatch(/^[245]\d{2}$/);
      expect(fixed.ContentType, id).toBe("text/html");
      const body = fixed.MessageBody;
      const choices =
        typeof body === "string"
          ? [body]
          : (((body as CfnObject)["Fn::If"] as unknown[] | undefined)?.slice(1) ?? [(body as CfnObject)["Fn::Sub"]]);
      for (const choice of choices) {
        const html = String(choice).replace("$" + "{ConsoleHostname}", "x".repeat(253));
        expect(Buffer.byteLength(html), id).toBeLessThanOrEqual(1024);
        expect(html, id).toContain('<meta name="referrer" content="no-referrer">');
        expect(html, id).toContain(
          `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'">`,
        );
        expect(html, id).not.toMatch(/<(script|iframe|img|form)\b/);
        pages.push(id);
      }
    }
    for (const child of Object.values(value)) inspect(child, id);
  }
  for (const [id, resource] of Object.entries(edge)) inspect(resource, id);
  expect(new Set(pages)).toEqual(
    new Set([
      "HttpsListener",
      "SignedOutRule",
      "ConsoleSignInRestartRule",
      "SignInHelpRule",
      "ConsoleRule",
      "SignerRule",
      "SignerSignOutRule",
      "SignerSignOutThirdRangeRule",
    ]),
  );
});

it("distinguishes protected object versions and retained log groups from a service deletion lock", () => {
  expect(props(hub.StateBucket)).toMatchObject({
    ObjectLockEnabled: true,
    ObjectLockConfiguration: {
      Rule: { DefaultRetention: { Mode: "COMPLIANCE", Days: { Ref: "StateRetentionDays" } } },
    },
  });
  expect(JSON.stringify(props(hub.StateBucketPolicy))).toContain("DenyEveryoneElse");
  expect(hub.LedgerLogGroup).toMatchObject({
    DeletionPolicy: "Retain",
    UpdateReplacePolicy: "Retain",
    Properties: { DeletionProtectionEnabled: true, RetentionInDays: 400, KmsKeyId: { Ref: "LedgerKeyArn" } },
  });
  expect(hub.LedgerProtectionRule?.Condition).toBeUndefined();
  expect(JSON.stringify(props(hub.LedgerProtectionRule))).toContain("DeleteLogGroup");
  expect(whySentence("hub/LedgerLogGroup")).toContain("Deletion protection");
});

it("confines both deployment functions to their own log streams and keeps inputs out of diagnostics", () => {
  const fns = allLambdaFacts().filter((f) => f.template === "applier");
  expect(fns).toHaveLength(2);
  for (const f of fns) {
    expect(f.logGroupCreatedHere).toBe(true);
    expect(f.logGroup).toBe(`/aws/lambda/${f.functionName}`);
    for (const policy of [f.statements, f.boundary]) {
      if (!policy) throw new Error("missing log boundary");
      for (const action of LOG_WRITE_ACTIONS) {
        for (const target of fns) {
          const resource = logGroupArn(target);
          expect(evaluate(policy, { action, resource, context: {}, unproven: "assume" }).allowed, resource).toBe(
            target === f,
          );
        }
        for (const resource of [
          logGroupArn(f).replace(f.account, "888888888888"),
          logGroupArn(f).replace(f.region, "other"),
          logGroupArn(f).replace(":*", "-other:*"),
        ])
          expect(evaluate(policy, { action, resource, context: {}, unproven: "assume" }).allowed, resource).toBe(false);
      }
    }
  }
  const dir = new URL("../src/applier/", import.meta.url);
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts")))
    expect(readFileSync(new URL(file, dir), "utf8"), file).not.toMatch(
      /\bconsole\.(log|info|warn|error|debug)\(|process\.std(out|err)\.write\(/,
    );
});

it("expires superseded alert history and checkpoint versions after the state retention period", () => {
  const rules = (props(hub.StateBucket).LifecycleConfiguration as CfnObject).Rules;
  expect(rules).toContainEqual({
    Id: "alert-publish-versions",
    Status: "Enabled",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: literal CloudFormation substitution.
    Prefix: { "Fn::Sub": "wardensec/${InstallId}/notify/alert-publishes" },
    NoncurrentVersionExpiration: { NoncurrentDays: { Ref: "StateRetentionDays" } },
  });
});
