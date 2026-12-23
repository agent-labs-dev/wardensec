import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseTemplate } from "../../../tools/cfn.js";
import {
  answer,
  authorizeLocation,
  awsError,
  CLIENT_ID,
  CONSOLE,
  type EstateOptions,
  estate,
  listenerRules,
  NOW,
  OLD_NAME_SERVERS,
  POOL_ARN,
  SIGNER,
  shapeIssues,
  TG_CONSOLE,
  TG_SIGNER,
  ZONE,
  ZONE_NAME_SERVERS,
} from "../__fixtures__/estate.js";
import { AwsCallError } from "../aws-call.js";
import { BundleError } from "../bundle.js";
import { edgeProbe, ProbeError } from "../probe.js";
import { runCheck } from "./index.js";
import { r01Address, signInClientId } from "./r01-address.js";

async function r1(opts: EstateOptions = {}) {
  const e = estate(opts);
  const result = await r01Address(e.deps).run(e.ctx);
  expect(shapeIssues(result)).toEqual([]);
  return { e, result };
}

const DRIFT =
  /^https:\/\/eu-central-1\.console\.aws\.amazon\.com\/cloudformation\/home\?region=eu-central-1#\/stacks\/drifts\?stackId=/;

describe("R1 Your address is live", () => {
  it("is done when DNS, certificate, rules, firewall and the outside view all hold", async () => {
    const { e, result } = await r1();
    expect(result.status).toBe("done");
    expect(result.summary).toBe(`${CONSOLE} and ${SIGNER} answer the internet only with a sign-in.`);
    expect(result.evidence.map((x) => x.label)).toEqual([
      "Public DNS",
      "Certificate",
      "Listener rules",
      "Web firewall",
      "Sign-in",
      "Other host names",
    ]);
    expect(result.evidence[2]?.value).toBe("3 forwarding rules sign in with Cognito first");
    expect(e.probe.requests).toEqual([
      `https://${CONSOLE}/|`,
      `https://${SIGNER}/sign|`,
      `https://${CONSOLE}/|unknown.invalid`,
      `https://${CONSOLE}/signed-out|`,
    ]);
    expect(e.dns.queries).toEqual([`${ZONE}|NS|1.1.1.1`, `${ZONE}|NS|8.8.8.8`]);
  });

  it("waits while one public resolver still holds the old delegation", async () => {
    const { result } = await r1({ dns: { [`${ZONE}|NS|8.8.8.8`]: answer(OLD_NAME_SERVERS) } });
    expect(result.status).toBe("waiting");
    expect(result.retryAfterSec).toBe(15);
    expect(result.summary).toBe(
      "1.1.1.1 already answers with this zone's name servers for wardensec.example.com; 8.8.8.8 still holds an older answer.",
    );
  });

  it("names the older zone and the four values when public DNS points elsewhere", async () => {
    const { result } = await r1({
      dns: {
        [`${ZONE}|NS|1.1.1.1`]: answer(OLD_NAME_SERVERS),
        [`${ZONE}|NS|8.8.8.8`]: answer(OLD_NAME_SERVERS),
      },
    });
    expect(result.status).toBe("problem");
    for (const resolver of ["1.1.1.1", "8.8.8.8"]) expect(result.summary).toContain(`${resolver}: NOERROR (ns-5`);
    expect(result.summary).toContain(
      "Public DNS answers ns-5... for wardensec.example.com, but this zone's name servers are ns-1... The NS records at Cloudflare point at an older zone. Replace them with the four values below.",
    );
    expect(result.fix?.copy).toBe([...ZONE_NAME_SERVERS].sort().join("\n"));
  });

  // route53-here means the parent domain is already served by Route 53 in this account. The address stack then
  // creates no zone and no delegation — it prints "No records to add" — and Warden's names are records inside the
  // parent. Asking for NS records under a name nobody delegated answers NXDOMAIN for ever, which held this row and
  // the three acts it verifies permanently unverified on an install that was reachable in a browser. On that path
  // the row asks the question it is actually for: does the address answer.
  it("asks whether the address answers when Route 53 here already serves the parent", async () => {
    const host = "console.wardensec.example.com";
    const nx = answer([], "NXDOMAIN");
    const reachable = await r1({
      edge: { parameters: { WhereDnsLives: "route53-here" } },
      // No delegation for the zone name, which is the normal state on this path, and an answer for the address.
      dns: {
        [`${ZONE}|NS|1.1.1.1`]: nx,
        [`${ZONE}|NS|8.8.8.8`]: nx,
        [`${host}|A|1.1.1.1`]: answer(["203.0.113.10"]),
        [`${host}|A|8.8.8.8`]: answer(["203.0.113.10"]),
      },
    });
    expect(reachable.result.summary).not.toContain("no delegation");
    expect(JSON.stringify(reachable.result.evidence)).toContain("served from this account's Route 53");

    const unreachable = await r1({
      edge: { parameters: { WhereDnsLives: "route53-here" } },
      dns: { [`${host}|A|1.1.1.1`]: nx, [`${host}|A|8.8.8.8`]: nx },
    });
    expect(unreachable.result.status).toBe("problem");
    expect(unreachable.result.summary).toContain(`returned an address for ${host}`);
    expect(unreachable.result.summary).toContain("(NXDOMAIN at 1.1.1.1, NXDOMAIN at 8.8.8.8)");
  });

  // The two resolvers are two separate questions and they answer separately. A name that is gone at one and a
  // resolver that is broken at the other are different faults with different fixes, so the message says what each
  // one said instead of picking a code and attributing it to both.
  it("gives each resolver its own result when the two disagree", async () => {
    const host = "console.wardensec.example.com";
    const { result } = await r1({
      edge: { parameters: { WhereDnsLives: "route53-here" } },
      dns: {
        [`${host}|A|1.1.1.1`]: answer([], "NXDOMAIN"),
        [`${host}|A|8.8.8.8`]: answer([], "SERVFAIL"),
      },
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      `Neither public resolver returned an address for ${host} (NXDOMAIN at 1.1.1.1, SERVFAIL at 8.8.8.8).`,
    );
  });

  it("says when public DNS has no delegation at all", async () => {
    const nx = answer([], "NXDOMAIN");
    const { result } = await r1({ dns: { [`${ZONE}|NS|1.1.1.1`]: nx, [`${ZONE}|NS|8.8.8.8`]: nx } });
    expect(result.summary).toBe(
      "Neither public resolver returned name servers for wardensec.example.com (NXDOMAIN at 1.1.1.1, NXDOMAIN at 8.8.8.8).",
    );
    expect(result.fix?.text).toBe(
      "At Cloudflare, add four NS records for wardensec.example.com with these values, then reload in two minutes.",
    );
  });

  it("names a sign-in redirect for another app client, and points at drift detection", async () => {
    const { result } = await r1({
      probe: { [`https://${CONSOLE}/|`]: { status: 302, location: authorizeLocation("7abcdefexample00000000000") } },
    });
    expect(result.summary).toBe(
      "The sign-in redirect names client id 7abc..., not this stack's 1exa...: a rule was changed outside the stack. See the alert e-mail and run CloudFormation drift detection on wardensec-edge.",
    );
    expect(result.fix?.link).toMatch(DRIFT);
  });

  it("refuses an address that answers without sending a stranger to sign in", async () => {
    const open = await r1({ probe: { [`https://${SIGNER}/sign|`]: { status: 200, location: null } } });
    expect(open.result.summary).toBe(
      `https://${SIGNER}/sign answered 200 instead of sending a visitor without a session to wardensec-edge-abcdefgh.auth.eu-central-1.amazoncognito.com.`,
    );
    const elsewhere = await r1({
      probe: { [`https://${CONSOLE}/|`]: { status: 302, location: authorizeLocation(undefined, "evil.example.net") } },
    });
    expect(elsewhere.result.status).toBe("problem");
    const catchAll = await r1({ probe: { [`https://${CONSOLE}/|unknown.invalid`]: { status: 200, location: null } } });
    expect(catchAll.result.summary).toBe(
      "The load balancer answered 200 for an unknown host name instead of 404, so a rule outside the stack matches every host.",
    );
    const signedOut = await r1({ probe: { [`https://${CONSOLE}/signed-out|`]: { status: 302, location: "x" } } });
    expect(signedOut.result.summary).toBe("The signed-out page answered 302 instead of 200.");
  });

  it("says when the address cannot be reached at all", async () => {
    const { result } = await r1({ probe: { [`https://${CONSOLE}/|`]: new ProbeError("ECONNREFUSED") } });
    expect(result.summary).toBe(`https://${CONSOLE}/ could not be reached from here (ECONNREFUSED).`);
  });

  it("is a problem when the console fails but the rest of the internet answers from here", async () => {
    const e = estate();
    const probe = edgeProbe({
      hosts: [CONSOLE, SIGNER],
      get: (o) =>
        o.hostname === "aws.amazon.com"
          ? Promise.resolve({ status: 200, location: null })
          : Promise.reject(new ProbeError("ECONNREFUSED")),
    });
    const result = await r01Address(e.deps).run({ ...e.ctx, probe });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(`https://${CONSOLE}/ could not be reached from here (ECONNREFUSED).`);
  });

  it("waits, and says nothing was learned, when no HTTPS leaves the machine it runs on", async () => {
    const e = estate();
    const probe = edgeProbe({ hosts: [CONSOLE, SIGNER], get: () => Promise.reject(new ProbeError("PROXY_DENIED")) });
    const result = await r01Address(e.deps).run({ ...e.ctx, probe });
    expect(result.status).toBe("waiting");
    expect(result.summary).toBe(
      "The console could not be probed from where this row runs (PROXY_DENIED), and neither could https://aws.amazon.com/, so nothing was learned about the console endpoint.",
    );
  });

  it("waits, and says nothing was learned, when the resolvers answer NXDOMAIN even for aws.amazon.com", async () => {
    const nx = answer([], "NXDOMAIN");
    const { result } = await r1({
      dns: {
        [`${ZONE}|NS|1.1.1.1`]: nx,
        [`${ZONE}|NS|8.8.8.8`]: nx,
        "aws.amazon.com|A|1.1.1.1": nx,
        "aws.amazon.com|A|8.8.8.8": nx,
      },
    });
    expect(result.status).toBe("waiting");
    expect(result.summary).toBe(
      "Public DNS cannot be read from where this row runs: 1.1.1.1 and 8.8.8.8 do not resolve aws.amazon.com from here, so nothing was learned about the address.",
    );
  });

  it("refuses a forwarding rule that does not sign in with this pool first, or allows strangers through", async () => {
    const without = listenerRules().map((rule) =>
      rule.Priority === "10" ? { ...rule, Actions: [{ Type: "forward", Order: 1 }] } : rule,
    );
    const a = await r1({ routes: { "elasticloadbalancing:DescribeRules": () => ({ Rules: without }) } });
    expect(a.result.summary).toBe(
      "Listener rule 10 forwards requests without signing them in with this user pool first.",
    );
    const allow = listenerRules().map((rule) => {
      if (rule.Priority !== "20") return rule;
      const [signIn, forward] = rule.Actions as Record<string, Record<string, unknown>>[];
      return {
        ...rule,
        Actions: [
          {
            ...signIn,
            AuthenticateCognitoConfig: { ...signIn?.AuthenticateCognitoConfig, OnUnauthenticatedRequest: "allow" },
          },
          forward,
        ],
      };
    });
    const b = await r1({ routes: { "elasticloadbalancing:DescribeRules": () => ({ Rules: allow }) } });
    expect(b.result.summary).toBe(
      "Listener rule 20 forwards requests without signing them in with this user pool first.",
    );
    const forwardDefault = listenerRules().map((rule) =>
      rule.IsDefault === true ? { ...rule, Actions: [{ Type: "forward", Order: 1 }] } : rule,
    );
    const c = await r1({ routes: { "elasticloadbalancing:DescribeRules": () => ({ Rules: forwardDefault }) } });
    expect(c.result.summary).toBe(
      "The HTTPS listener's default action is forward, not a fixed 404, so unknown host names reach something.",
    );
  });

  // The edge template's sign-in help rule forwards without sign-in by design, and only for that one page.
  const signInHelpRule = (over: Record<string, unknown> = {}) => ({
    RuleArn: "arn:aws:elasticloadbalancing:eu-central-1:111122223333:listener-rule/app/x/3",
    Priority: "3",
    Conditions: [
      { Field: "host-header", HostHeaderConfig: { Values: [CONSOLE] } },
      { Field: "path-pattern", PathPatternConfig: { Values: ["/sign-in-help"] } },
      { Field: "http-request-method", HttpRequestMethodConfig: { Values: ["GET"] } },
    ],
    Actions: [{ Type: "forward", Order: 1, TargetGroupArn: TG_CONSOLE }],
    ...over,
  });

  it("allows the exact sign-in help rule and refuses every wider form of it", async () => {
    const withHelp = (rule: Record<string, unknown>) => ({
      routes: { "elasticloadbalancing:DescribeRules": () => ({ Rules: [...listenerRules(), rule] }) },
    });
    const ok = await r1(withHelp(signInHelpRule()));
    expect(ok.result.status).toBe("done");
    expect(ok.result.evidence[2]?.value).toBe("3 forwarding rules sign in with Cognito first");

    const wider: [string, Record<string, unknown>][] = [
      [
        "a wider path",
        signInHelpRule({
          Conditions: [
            { Field: "host-header", HostHeaderConfig: { Values: [CONSOLE] } },
            { Field: "path-pattern", PathPatternConfig: { Values: ["/sign-in-help*"] } },
            { Field: "http-request-method", HttpRequestMethodConfig: { Values: ["GET"] } },
          ],
        }),
      ],
      [
        "a second path value",
        signInHelpRule({
          Conditions: [
            { Field: "host-header", HostHeaderConfig: { Values: [CONSOLE] } },
            { Field: "path-pattern", PathPatternConfig: { Values: ["/sign-in-help", "/sign-in-help/*"] } },
            { Field: "http-request-method", HttpRequestMethodConfig: { Values: ["GET"] } },
          ],
        }),
      ],
      [
        "a non-GET method",
        signInHelpRule({
          Conditions: [
            { Field: "host-header", HostHeaderConfig: { Values: [CONSOLE] } },
            { Field: "path-pattern", PathPatternConfig: { Values: ["/sign-in-help"] } },
            { Field: "http-request-method", HttpRequestMethodConfig: { Values: ["POST"] } },
          ],
        }),
      ],
      [
        "another host",
        signInHelpRule({
          Conditions: [
            { Field: "host-header", HostHeaderConfig: { Values: [SIGNER] } },
            { Field: "path-pattern", PathPatternConfig: { Values: ["/sign-in-help"] } },
            { Field: "http-request-method", HttpRequestMethodConfig: { Values: ["GET"] } },
          ],
        }),
      ],
      [
        "no method condition",
        signInHelpRule({
          Conditions: [
            { Field: "host-header", HostHeaderConfig: { Values: [CONSOLE] } },
            { Field: "path-pattern", PathPatternConfig: { Values: ["/sign-in-help"] } },
          ],
        }),
      ],
      ["another target group", signInHelpRule({ Actions: [{ Type: "forward", Order: 1, TargetGroupArn: TG_SIGNER }] })],
      [
        "duplicate condition types",
        signInHelpRule({
          Conditions: [
            { Field: "host-header", HostHeaderConfig: { Values: [CONSOLE] } },
            { Field: "path-pattern", PathPatternConfig: { Values: ["/sign-in-help"] } },
            { Field: "path-pattern", PathPatternConfig: { Values: ["/sign-in-help"] } },
          ],
        }),
      ],
      [
        "a redirect action beside the forward",
        signInHelpRule({
          Actions: [
            { Type: "forward", Order: 1, TargetGroupArn: TG_CONSOLE },
            { Type: "redirect", Order: 2 },
          ],
        }),
      ],
      [
        "a url-rewrite transform",
        signInHelpRule({
          Transforms: [
            { Type: "url-rewrite", UrlRewriteConfig: { Rewrites: [{ Regex: "^/sign-in-help$", Replace: "/" }] } },
          ],
        }),
      ],
      [
        "a host-header-rewrite transform",
        signInHelpRule({
          Transforms: [
            {
              Type: "host-header-rewrite",
              HostHeaderRewriteConfig: { Rewrites: [{ Regex: "^console\\.", Replace: "sign." }] },
            },
          ],
        }),
      ],
      [
        "ForwardConfig with a wrong target group",
        signInHelpRule({
          Actions: [{ Type: "forward", Order: 1, ForwardConfig: { TargetGroups: [{ TargetGroupArn: TG_SIGNER }] } }],
        }),
      ],
      [
        "ForwardConfig with two target groups",
        signInHelpRule({
          Actions: [
            {
              Type: "forward",
              Order: 1,
              ForwardConfig: { TargetGroups: [{ TargetGroupArn: TG_CONSOLE }, { TargetGroupArn: TG_SIGNER }] },
            },
          ],
        }),
      ],
      [
        "contradictory TargetGroupArn and ForwardConfig",
        signInHelpRule({
          Actions: [
            {
              Type: "forward",
              Order: 1,
              TargetGroupArn: TG_CONSOLE,
              ForwardConfig: { TargetGroups: [{ TargetGroupArn: TG_CONSOLE }, { TargetGroupArn: TG_SIGNER }] },
            },
          ],
        }),
      ],
    ];
    for (const [name, rule] of wider) {
      const refused = await r1(withHelp(rule));
      expect(refused.result.status, name).toBe("problem");
      expect(refused.result.summary, name).toBe(
        "Listener rule 3 forwards requests without signing them in with this user pool first.",
      );
    }
    const missingOutput = await r1({
      ...withHelp(signInHelpRule()),
      edge: { outputs: { ConsoleTargetGroupArn: "" } },
    });
    expect(missingOutput.result.status).toBe("problem");
    const forwardOk = await r1(
      withHelp(
        signInHelpRule({
          Actions: [{ Type: "forward", Order: 1, ForwardConfig: { TargetGroups: [{ TargetGroupArn: TG_CONSOLE }] } }],
        }),
      ),
    );
    expect(forwardOk.result.status).toBe("done");
  });

  it("exempts only the exact sign-out hop to the signer, with the configured source ranges", async () => {
    const cidrs = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"];
    const host = { Field: "host-header", HostHeaderConfig: { Values: [SIGNER] } };
    const path = { Field: "path-pattern", PathPatternConfig: { Values: ["/signout"] } };
    const method = { Field: "http-request-method", HttpRequestMethodConfig: { Values: ["GET"] } };
    const source = (Values: string[]) => ({ Field: "source-ip", SourceIpConfig: { Values } });
    const hop = {
      RuleArn: "arn:test:sign-out",
      Priority: "19",
      Conditions: [host, path, method],
      Actions: [{ Type: "forward", TargetGroupArn: TG_SIGNER }],
    };
    const check = (over: Record<string, unknown>, ranges: string[] = []) =>
      r1({
        edge: { parameters: { SignerIngressCidrs: ranges.join(",") } },
        routes: { "elasticloadbalancing:DescribeRules": () => ({ Rules: [...listenerRules(), { ...hop, ...over }] }) },
      });
    expect((await check({})).result.status).toBe("done");
    for (const over of [
      { Priority: "18" },
      { Transforms: [{}] },
      { Actions: [{ Type: "forward", TargetGroupArn: TG_CONSOLE }] },
      { Conditions: [host, path] },
      { Conditions: [host, path, { Field: "http-request-method", Values: ["POST"] }] },
      { Conditions: [host, { Field: "path-pattern", Values: ["/signout*"] }, method] },
      { Conditions: [{ Field: "host-header", Values: [CONSOLE] }, path, method] },
      {
        Conditions: [
          host,
          { Field: "path-pattern", PathPatternConfig: { Values: ["/signout"], RegexValues: [".*"] } },
          method,
        ],
      },
    ])
      expect((await check(over)).result.status).toBe("problem");
    expect((await check({}, cidrs)).result.status).toBe("problem");
    expect((await check({ Conditions: [...hop.Conditions, source(["0.0.0.0/0"])] }, cidrs)).result.status).toBe(
      "problem",
    );
    expect((await check({ Conditions: [...hop.Conditions, source(cidrs.slice(0, 2))] }, cidrs)).result.status).toBe(
      "done",
    );
    expect(
      (await check({ Priority: "18", Conditions: [...hop.Conditions, source(cidrs.slice(2))] }, cidrs)).result.status,
    ).toBe("done");
  });

  it("passes on the listener rules the shipped edge template itself defines", async () => {
    const root = fileURLToPath(new URL("../../../", import.meta.url));
    const template = parseTemplate(readFileSync(join(root, "infra/cloudformation/wardensec-edge.yaml"), "utf8")) as {
      Resources: Record<string, { Type?: string; Condition?: string; Properties?: Record<string, unknown> }>;
    };
    const resolve = (value: unknown): unknown => {
      if (typeof value !== "object" || value === null || Array.isArray(value)) return value;
      const ref = (value as { Ref?: unknown }).Ref;
      if (typeof ref !== "string") return value;
      return (
        (
          {
            ConsoleHostname: CONSOLE,
            SigningHostname: SIGNER,
            EdgeUserPoolArn: POOL_ARN,
            EdgeClientId: CLIENT_ID,
            ConsoleTargetGroup: TG_CONSOLE,
            SignerTargetGroup: TG_SIGNER,
          } as Record<string, string>
        )[ref] ?? value
      );
    };
    const onBranch = (value: unknown): unknown => {
      const branches = (value as { "Fn::If"?: unknown[] } | null)?.["Fn::If"];
      return Array.isArray(branches) ? branches[1] : value;
    };
    const rules: Record<string, unknown>[] = [];
    const names: string[] = [];
    for (const [name, resource] of Object.entries(template.Resources)) {
      const props = resource.Properties ?? {};
      if (name === "HttpsListener" && resource.Type === "AWS::ElasticLoadBalancingV2::Listener") {
        const defaults = (props.DefaultActions as Record<string, unknown>[]) ?? [];
        rules.push({
          RuleArn: `arn:test:${name}`,
          Priority: "default",
          IsDefault: true,
          Actions: defaults.map((a, i) => ({ Type: a.Type, Order: i + 1 })),
        });
        continue;
      }
      if (resource.Type !== "AWS::ElasticLoadBalancingV2::ListenerRule") continue;
      if (resource.Condition === "ThirdSignerRange") continue;
      names.push(name);
      const conditions = ((props.Conditions as unknown[]) ?? [])
        .map((c) => {
          const branches = (c as { "Fn::If"?: unknown[] } | null)?.["Fn::If"];
          // The signer rule's source-ip condition is absent unless signer ingress is restricted.
          if (Array.isArray(branches)) return null;
          const condition = c as Record<string, Record<string, unknown[]>>;
          const out: Record<string, unknown> = { Field: condition.Field };
          for (const key of ["HostHeaderConfig", "PathPatternConfig", "HttpRequestMethodConfig", "SourceIpConfig"]) {
            const values = condition[key]?.Values;
            if (Array.isArray(values)) out[key] = { Values: values.map(resolve) };
          }
          return out;
        })
        .filter((c) => c !== null);
      const actions = ((onBranch(props.Actions) as Record<string, unknown>[]) ?? []).map((a) => {
        const out: Record<string, unknown> = { Type: a.Type, Order: a.Order };
        if (a.TargetGroupArn !== undefined) out.TargetGroupArn = resolve(a.TargetGroupArn);
        const auth = a.AuthenticateCognitoConfig as Record<string, unknown> | undefined;
        if (auth !== undefined)
          out.AuthenticateCognitoConfig = {
            UserPoolArn: resolve(auth.UserPoolArn),
            UserPoolClientId: resolve(auth.UserPoolClientId),
            OnUnauthenticatedRequest: auth.OnUnauthenticatedRequest,
          };
        return out;
      });
      rules.push({
        RuleArn: `arn:test:${name}`,
        Priority: String(props.Priority),
        Conditions: conditions,
        Actions: actions,
      });
    }
    expect(names).toContain("SignInHelpRule");
    expect(names).toContain("SignerSignOutRule");
    const { result } = await r1({ routes: { "elasticloadbalancing:DescribeRules": () => ({ Rules: rules }) } });
    expect(result.status).toBe("done");
    expect(result.evidence[2]?.value).toBe("2 forwarding rules sign in with Cognito first");
  });

  it("holds the certificate to exactly the two addresses, issued and not about to lapse", async () => {
    const certificate = (over: Record<string, unknown>) => ({
      "acm:DescribeCertificate": () => ({
        Certificate: {
          DomainName: CONSOLE,
          SubjectAlternativeNames: [CONSOLE, SIGNER],
          Status: "ISSUED",
          NotAfter: new Date(NOW.getTime() + 200 * 86_400_000),
          ...over,
        },
      }),
    });
    const wildcard = await r1({ routes: certificate({ SubjectAlternativeNames: [CONSOLE, SIGNER, `*.${ZONE}`] }) });
    expect(wildcard.result.summary).toBe(
      `The load balancer's certificate covers *.wardensec.example.com, ${CONSOLE}, ${SIGNER}, not exactly ${CONSOLE} and ${SIGNER}.`,
    );
    const lapsing = await r1({ routes: certificate({ NotAfter: new Date(NOW.getTime() + 10 * 86_400_000) }) });
    expect(lapsing.result.summary).toBe(
      "The certificate expires on 22 Sep 2026. ACM renews it only while its validation records stay in wardensec.example.com.",
    );
    expect(lapsing.result.fix?.link).toBe(
      "https://console.aws.amazon.com/route53/v2/hostedzones#ListRecordSets/Z0123456789EXAMPLE",
    );
    const pending = await r1({ routes: certificate({ Status: "PENDING_VALIDATION" }) });
    expect(pending.result.status).toBe("waiting");
    const revoked = await r1({ routes: certificate({ Status: "REVOKED" }) });
    expect(revoked.result.summary).toBe(`The certificate for ${CONSOLE} is REVOKED, so browsers refuse the console.`);
  });

  it("refuses a user pool or load balancer without the web firewall", async () => {
    const { result } = await r1({
      routes: {
        "wafv2:GetWebACLForResource": (input) =>
          String(input.ResourceArn).includes(":userpool/") ? {} : { WebACL: { Name: "wardensec-edge" } },
      },
    });
    expect(result.summary).toBe("No web firewall is attached to the user pool.");
  });

  // Regression: avoid reporting "this page's role may not call wafv2:GetWebACLForResource (AccessDeniedException)" for a stack
  // whose two firewall reads CloudTrail shows succeeding. The row now reads each resource on its own and says what AWS
  // answered for it.
  describe("the web firewall, read per resource", () => {
    const acl = (name: string) => ({
      WebACL: { Name: name, ARN: `arn:aws:wafv2:eu-central-1:111111111111:regional/webacl/${name}/1` },
    });
    const refusal = (kind: { deniedBy?: AwsCallError["deniedBy"]; noAllowIn: AwsCallError["noAllowIn"] }) =>
      new AwsCallError(
        "wafv2",
        "GetWebACLForResource",
        "AccessDeniedException",
        400,
        undefined,
        kind.deniedBy ?? null,
        { action: "cognito-idp:GetWebACLForResource", noAllowIn: kind.noAllowIn },
      );

    it("passes when the load balancer and the user pool are both associated, as A10 creates them", async () => {
      const { e, result } = await r1({ routes: { "wafv2:GetWebACLForResource": () => acl("wardensec-edge") } });
      expect(result.status).toBe("done");
      const reads = e.aws.calls
        .filter((c) => c.action === "GetWebACLForResource")
        .map((c) => String(c.input.ResourceArn));
      expect(reads.filter((a) => a.includes(":loadbalancer/"))).toHaveLength(1);
      expect(reads.filter((a) => a.includes(":userpool/"))).toHaveLength(1);
    });

    it("says the load balancer has no firewall when its association is missing, never an access refusal", async () => {
      const { result } = await r1({
        routes: {
          "wafv2:GetWebACLForResource": (input) =>
            String(input.ResourceArn).includes(":loadbalancer/") ? {} : acl("wardensec-edge"),
        },
      });
      expect(result.status).toBe("problem");
      expect(result.summary).toBe("No web firewall is attached to the load balancer.");
      expect(`${result.summary} ${result.fix?.text}`).not.toMatch(/may not call|AccessDenied|Allow /);
    });

    it("names the user pool and the action AWS refused, when the dependent permission is the one missing", async () => {
      const { result } = await r1({
        routes: {
          "wafv2:GetWebACLForResource": (input) => {
            if (String(input.ResourceArn).includes(":userpool/")) throw refusal({ noAllowIn: "identity-based policy" });
            return acl("wardensec-edge");
          },
        },
      });
      expect(result.status).toBe("problem");
      expect(result.summary).toBe(
        "The web firewall of the user pool could not be read: AWS answered wafv2:GetWebACLForResource with AccessDeniedException, because no identity-based policy allows cognito-idp:GetWebACLForResource.",
      );
      expect(result.fix?.text).toBe("Allow cognito-idp:GetWebACLForResource for this session's role, then reload.");
    });

    it("names the layer, and offers no grant, when an explicit deny is what refused it", async () => {
      const { result } = await r1({
        routes: {
          "wafv2:GetWebACLForResource": () => {
            throw refusal({ deniedBy: "service control policy", noAllowIn: null });
          },
        },
      });
      expect(result.summary).toContain("The web firewall of the load balancer could not be read");
      expect(result.summary).toContain(
        "an explicit deny in a service control policy covering cognito-idp:GetWebACLForResource",
      );
      expect(result.fix?.text).not.toMatch(/^Allow /);
    });

    it("leaves a timeout to the row's own budget answer", async () => {
      const e = estate({
        routes: {
          "wafv2:GetWebACLForResource": () => {
            throw new AwsCallError("wafv2", "GetWebACLForResource", "Timeout", null);
          },
        },
      });
      const result = await runCheck(r01Address(e.deps), e.ctx, e.deps);
      expect(result.summary).toContain("in 5 s; reload");
    });
  });

  it("refuses when the stack's outputs no longer match the values sign-ins are verified against", async () => {
    const { result } = await r1({ edge: { outputs: { UserPoolClientId: "2otherclient0000000000000" } } });
    expect(result.summary).toBe(
      "wardensec-edge's UserPoolClientId output no longer matches the value this page checks sign-ins against: the stack changed after this page was deployed.",
    );
  });

  // The reason and the remedy are the bundle's, because where the list was looked for is the whole of what the
  // operator needs. The sentence this replaced said it was missing "beside this page's code" and told them to update
  // the edge stack — false on a `warden setup` run from a checkout, where the file is in the repository at data/.
  it("says where the pinned Public Suffix List was looked for, in the words of whoever looked", async () => {
    const { result } = await r1({
      bundle: {
        psl: () => {
          throw new BundleError(
            "public-suffix-list.dat is not at /src/setup/public-suffix-list.dat",
            "Use the repo copy.",
          );
        },
      },
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "The pinned Public Suffix List did not load, so the addresses could not be checked: public-suffix-list.dat is not at /src/setup/public-suffix-list.dat.",
    );
    expect(result.fix?.text).toBe("Use the repo copy.");
  });

  // Anything else the hostname check throws is not a missing data file, and reporting it as one would send the
  // operator to look for a file that is exactly where it should be.
  it("does not report an unrelated failure as a data file that did not ship", async () => {
    const e = estate({
      bundle: {
        psl: () => {
          throw new Error("something else entirely");
        },
      },
    });
    const result = await runCheck(r01Address(e.deps), e.ctx, e.deps);
    expect(result.status).toBe("problem");
    expect(result.summary).toContain("the check stopped on an answer it did not expect");
  });

  it("renders AccessDenied on a read as a problem naming the action", async () => {
    const e = estate({
      routes: {
        "route53:GetHostedZone": () => {
          throw awsError("route53", "GetHostedZone", "AccessDenied", 403);
        },
      },
    });
    const result = await runCheck(r01Address(e.deps), e.ctx, e.deps);
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "Could not check your address: this page's role may not call route53:GetHostedZone (AccessDenied).",
    );
  });

  it("reads a client id only from a redirect to this pool's authorize page", () => {
    expect(
      signInClientId(
        { status: 302, location: authorizeLocation() },
        "wardensec-edge-abcdefgh.auth.eu-central-1.amazoncognito.com",
      ),
    ).toBe("1example23456789abcdefghij");
    expect(signInClientId({ status: 301, location: authorizeLocation() }, "x")).toBeNull();
    expect(signInClientId({ status: 302, location: "/relative" }, "x")).toBeNull();
  });
});

it("reports a partial resolver answer for records in a parent zone", async () => {
  const host = "console.wardensec.example.com";
  const { result } = await r1({
    edge: { parameters: { WhereDnsLives: "route53-here" } },
    dns: { [`${host}|A|1.1.1.1`]: answer([], "NXDOMAIN"), [`${host}|A|8.8.8.8`]: answer(["203.0.113.10"]) },
  });
  expect(result.status).toBe("waiting");
  expect(result.summary).toBe(`8.8.8.8 answered for ${host}. 1.1.1.1 returned NXDOMAIN.`);
});

// A resolver this row cannot reach is not one that does not see the record: the console answering in a browser while
// R1 waited on 1.1.1.1's TIMEOUT was a live install's first day.
it("does not wait on a resolver it could not reach when the other answers", async () => {
  const host = "console.wardensec.example.com";
  for (const rcode of ["TIMEOUT", "REFUSED"] as const) {
    const here = await r1({
      edge: { parameters: { WhereDnsLives: "route53-here" } },
      dns: { [`${host}|A|1.1.1.1`]: answer([], rcode), [`${host}|A|8.8.8.8`]: answer(["203.0.113.10"]) },
    });
    expect(here.result.status).not.toBe("waiting");
    expect(here.result.summary).not.toContain(`1.1.1.1 returned ${rcode}`);
    expect(JSON.stringify(here.result.evidence)).toContain(
      `"8.8.8.8 answers for ${host}, served from this account's Route 53; 1.1.1.1 did not answer (${rcode})"`,
    );
    const delegated = await r1({
      dns: {
        [`${ZONE}|NS|1.1.1.1`]: answer([], rcode),
        [`${ZONE}|NS|8.8.8.8`]: answer([...ZONE_NAME_SERVERS]),
      },
    });
    expect(delegated.result.status).not.toBe("waiting");
    expect(JSON.stringify(delegated.result.evidence)).toContain(
      `"8.8.8.8 answers with this zone's 4 name servers; 1.1.1.1 did not answer (${rcode})"`,
    );
  }
});

describe("HTTPS after creating the aliases", () => {
  const consoleKey = `https://${CONSOLE}/|`;
  const signerKey = `https://${SIGNER}/sign|`;
  async function settle(failures: number, code: string, other: EstateOptions["probe"] = {}) {
    const answers = { ...other, [consoleKey]: new ProbeError(code) };
    const e = estate({ probe: answers });
    const parks: number[] = [];
    const sleeps: number[] = [];
    let elapsed = 0;
    e.deps.probeSettle = {
      maxWaitMs: 120_000,
      now: () => elapsed,
      beforeRetry: (ms) => {
        parks.push(ms);
        return Promise.resolve();
      },
      sleep: (ms) => {
        sleeps.push(ms);
        expect(parks).toEqual(sleeps);
        elapsed += ms;
        if (sleeps.length === failures) Reflect.deleteProperty(answers, consoleKey);
        return Promise.resolve();
      },
    };
    const result = await r01Address(e.deps).run(e.ctx);
    expect(shapeIssues(result)).toEqual([]);
    return { result, sleeps, elapsed, attempts: e.probe.requests.length / 4 };
  }
  it.each(["ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "ENOTFOUND", "EAI_AGAIN", "EPIPE"])(
    "parks before every retry and recovers from %s",
    async (code) => {
      const r = await settle(3, code);
      expect(r.result.status).toBe("done");
      expect(r.attempts).toBe(4);
      expect(r.sleeps).toEqual([2000, 4000, 8000]);
    },
  );
  it.each([
    [signerKey, new ProbeError("ERR_TLS_CERT_ALTNAME_INVALID")],
    [signerKey, new ProbeError("DEPTH_ZERO_SELF_SIGNED_CERT")],
    [signerKey, new ProbeError("EPROBENOTALLOWED")],
    [signerKey, { status: 200, location: null }],
    [signerKey, { status: 302, location: authorizeLocation("wrong") }],
    [signerKey, { status: 302, location: authorizeLocation(undefined, "other.example.com") }],
    [`${consoleKey}unknown.invalid`, { status: 200, location: null }],
    [`https://${CONSOLE}/signed-out|`, { status: 302, location: null }],
  ] as const)("never hides a permanent failure on %s behind a transient one (%j)", async (url, answer) => {
    const r = await settle(3, "ENOTFOUND", { [url]: answer });
    expect(r.result.status).toBe("problem");
    expect(r.result.summary).not.toContain("ENOTFOUND");
    expect(r.attempts).toBe(1);
    expect(r.sleeps).toEqual([]);
  });
  it("stops at two minutes and leaves setup pending", async () => {
    const r = await settle(Infinity, "ECONNREFUSED");
    expect(r.result.status).toBe("waiting");
    expect(r.result.summary).toContain("ECONNREFUSED");
    expect(Math.max(...r.sleeps)).toBe(10_000);
    expect(r.elapsed).toBe(120_000);
  });
  it("makes one attempt outside fresh setup", async () => {
    const { e, result } = await r1({ probe: { [signerKey]: new ProbeError("EAI_AGAIN") } });
    expect(result.status).toBe("problem");
    expect(e.probe.requests).toHaveLength(4);
  });
});
