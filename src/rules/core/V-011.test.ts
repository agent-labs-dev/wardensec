import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { EvidenceRecord, Finding, JsonValue } from "../../model/index.js";
import { normalisePolicyDocument } from "../../normalise/evidence.js";
import { copyFor } from "../../render/templates.js";
import { startCpuTimer } from "../../testing/__fixtures__/cpu-time.js";
import { ACCOUNT, baseInput, healthyReceipts, OTHER_ACCOUNT, receipt, resetCounters } from "../__fixtures__/estate.js";
import { orgsAccountRecord } from "../__fixtures__/V-008.js";
import { h } from "../__fixtures__/V-010.js";
import {
  bypassEstate,
  type Cond,
  crossAccountEstate,
  exposedEstate,
  NOT_ORG,
  ORG_ID,
  resource,
  type ShapeName,
  scopedEstate,
  statement,
  THIRD_ACCOUNT,
  V011_FIXTURES,
  v011Input,
} from "../__fixtures__/V-011.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { TITLES, V011 } from "./V-011.js";

// V-011 Resource-policy and organization perimeter: the policies of five kinds, secret and the bucket and key the s3
// and kms collectors read.

function run(input: ReturnType<typeof v011Input>): { findings: Finding[]; skipped: unknown[] } {
  const out = runEngine([V011], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return { findings: out.findings, skipped: out.skipped };
}
const one = (evidence: EvidenceRecord[]) => run(v011Input(evidence)).findings;
const checks = (fs: readonly Finding[]) => fs.map((f) => String(f.facts.check)).sort();

describe("V-011 contract", () => {
  it("satisfies the rule contract, is registered, introduced by this build and matches its catalog row", () => {
    expect(ruleContractViolations(V011)).toEqual([]);
    expect(RULES).toContain(V011);
    expect(RULES_INTRODUCED_HERE).toContain("V-011");
    expect(catalogMismatches(V011, catalogEntry(loadCatalog(), "V-011"))).toEqual([]);
  });

  it("passes its fixtures, and the files on disk are the scenarios", () => {
    resetCounters();
    for (const { path, fixture } of V011_FIXTURES) {
      const parsed = RuleFixture.parse(fixture);
      expect(runFixture(V011, parsed).failures, path).toEqual([]);
      const disk = JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"));
      expect(RuleFixture.parse(disk).name, path).toBe(parsed.name);
    }
  });
});

describe("the public shape", () => {
  it("grade a public Function URL separately from unscoped invocation", () => {
    const url = statement({
      actions: ["lambda:InvokeFunctionUrl"],
      conditions: [{ op: "StringEquals", key: "lambda:FunctionUrlAuthType", values: ["NONE"] }],
    });
    const [onlyUrl] = one([resource("lambda", "url-only", [url])]);
    if (onlyUrl === undefined) throw new Error("expected URL finding");
    expect(onlyUrl.severity.assigned).toBe("medium");
    expect(onlyUrl.title).toContain("Function URL");
    expect(onlyUrl.facts).toMatchObject({ auth_type: "NONE", public_by_design: false });
    expect(onlyUrl.facts).not.toHaveProperty("write");
    expect(copyFor(onlyUrl).fix).toContain("Settings › Resources public on purpose");
    expect(copyFor(onlyUrl).fix).not.toContain("aws:PrincipalOrgID");
    const [broader] = one([
      resource("lambda", "url-and-direct", [url, statement({ actions: ["lambda:InvokeFunction"] })]),
    ]);
    expect(broader?.severity.floor).toBe("high");
    expect(broader?.facts).toMatchObject({ shape: "public", write: true });
    const copy = copyFor(onlyUrl);
    for (const text of [copy.label, copy.what, copy.why, copy.fix, copy.agent]) {
      expect(text).not.toContain("aws:PrincipalOrgID");
      expect(text).not.toContain("write true");
    }
    // A public URL beside a grant to an outside account stays on that finding as internet exposure.
    const [both] = one([
      resource("lambda", "url-and-account", [
        url,
        statement({ accounts: [OTHER_ACCOUNT], actions: ["lambda:InvokeFunction"] }),
      ]),
    ]);
    expect(both?.facts).toMatchObject({ shape: "external", external_accounts: 1, function_url_statements: 1 });
    expect(both?.severity.floor).toBe("high");
    expect(both?.exposure.internet).toBe(true);
  });
  it("is critical for anyone, whether the grant writes or only reads, and says which", () => {
    const [queue] = one([resource("sqs", "q", [statement({ actions: ["sqs:SendMessage"] })])]);
    expect(queue?.title).toBe(TITLES.sqs_policy);
    expect(queue?.severity.floor).toBe("high");
    expect(queue?.exposure.internet).toBe(true);
    expect(queue?.facts).toMatchObject({ shape: "public", write: true, public_statements: 1 });
    const [repo] = one([resource("ecr", "r", [statement({ actions: ["ecr:BatchGetImage"] })])]);
    expect(repo?.exposure.internet).toBe(true);
    expect(repo?.facts.write).toBe(false);
  });

  it("reads a NotPrincipal Allow as everyone, and a NotAction or wildcard Allow as including writes", () => {
    const f = one([resource("sns", "t", [statement({ notPrincipal: true, accounts: [OTHER_ACCOUNT] })])]);
    expect(f[0]?.facts).toMatchObject({ shape: "public", write: true });
  });

  it("files a resource once however many statements open it", () => {
    const f = one([
      resource("lambda", "fn", [
        statement({ actions: ["lambda:InvokeFunction"] }),
        statement({ accounts: [OTHER_ACCOUNT], actions: ["lambda:GetFunction"] }),
      ]),
    ]);
    expect(f).toHaveLength(1);
    expect(f[0]?.facts).toMatchObject({ shape: "public", public_statements: 1, external_accounts: 1 });
  });

  it("leaves a bucket or key open to anyone to V-015 and V-007", () => {
    expect(
      one([
        resource("bucket", "b", [statement({ actions: ["s3:GetObject"] })]),
        resource("key", "k", [statement({ actions: ["kms:Decrypt"] })]),
      ]),
    ).toEqual([]);
  });
});

describe("the external shape", () => {
  it("leaves cross-account membership unresolved when directory collection was skipped by policy", () => {
    const evidence = [resource("sqs", "scoped", [statement({ accounts: [OTHER_ACCOUNT] })])];
    const fixtures = v011Input(evidence);
    const receipts = (fixtures.receipts ?? []).map((r) =>
      r.collector === "orgs" ? { ...r, status: "SKIPPED" as const, reason: "ByPolicy" as const } : r,
    );
    const [unresolved] = run({ ...fixtures, receipts }).findings;
    expect(unresolved?.facts).toMatchObject({ shape: "unresolved", unknown_accounts: 1 });
    expect(unresolved?.severity.floor).toBe("high");
    const open = resource("sqs", "public", [statement({ actions: ["sqs:SendMessage"] })]);
    expect(run({ ...fixtures, receipts, evidence: [open] }).findings[0]?.facts).toMatchObject({ shape: "public" });
  });

  it("files an account outside the organization, once per resource, counting distinct accounts", () => {
    const f = one([
      resource("secret", "s", [
        statement({ accounts: [OTHER_ACCOUNT, THIRD_ACCOUNT], actions: ["secretsmanager:GetSecretValue"] }),
        statement({ accounts: [OTHER_ACCOUNT], actions: ["secretsmanager:DescribeSecret"] }),
      ]),
    ]);
    expect(f).toHaveLength(1);
    expect(f[0]?.facts).toMatchObject({ shape: "external", external_accounts: 2 });
    expect(f[0]?.severity.floor).toBe("high");
    expect(f[0]?.exposure).toMatchObject({ internet: false });
  });

  it("does not file an account of the estate", () => {
    expect(one([resource("lambda", "fn", [statement({ accounts: ["123456789012"] })])])).toEqual([]);
  });

  it("does not file a known external account while its entry is live, and files it again once it lapses", () => {
    const entry = (expires: string) => ({
      policy: { allowlists: { known_external_accounts: [{ id: OTHER_ACCOUNT, expires, reason: "partner" }] } },
    });
    const evidence = [resource("sqs", "q", [statement({ accounts: [OTHER_ACCOUNT], actions: ["sqs:SendMessage"] })])];
    const live = RuleCtxInput.parse({ ...v011Input(evidence), ...entry("2027-01-01") });
    const lapsed = RuleCtxInput.parse({ ...v011Input(evidence), ...entry("2026-01-01") });
    const eng = (i: ReturnType<typeof RuleCtxInput.parse>) => runEngine([V011], buildRuleCtx(i), "detect").findings;
    expect(eng(live)).toEqual([]);
    expect(eng(lapsed)).toHaveLength(1);
  });

  it("keeps the grade of an account whose membership is unread, under a title that says so", () => {
    const input = baseInput({
      evidence: [resource("sqs", "q", [statement({ accounts: [OTHER_ACCOUNT] })])],
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "orgs"),
        receipt("orgs", { status: "FAILED", reason: "AccessDenied" }),
        receipt("sqs"),
      ],
    });
    const [f] = run(input).findings;
    expect(f?.title).toBe("Queue policy admits accounts whose organization membership was not read");
    expect(f?.title).not.toContain("outside");
    expect(f?.severity.floor).toBe("high");
    expect(f?.facts).toMatchObject({ shape: "unresolved", external_accounts: 0, unknown_accounts: 1 });
  });

  it("counts an organization account from the orgs read as inside", () => {
    const input = v011Input([resource("sqs", "q", [statement({ accounts: [OTHER_ACCOUNT] })])]);
    const f = run({ ...input, evidence: [...(input.evidence ?? []), orgsAccountRecord(OTHER_ACCOUNT)] }).findings;
    expect(f).toEqual([]);
  });

  it("judges a member account's resource against the hub's organization read", () => {
    const inSpoke = (r: EvidenceRecord): EvidenceRecord => ({ ...r, source: { ...r.source, account: OTHER_ACCOUNT } });
    const members = [orgsAccountRecord(ACCOUNT), orgsAccountRecord(OTHER_ACCOUNT)];
    const receipts = [...(v011Input([]).receipts ?? []), receipt("sqs", { account: OTHER_ACCOUNT })];
    const outside = inSpoke(resource("sqs", "out", [statement({ accounts: [THIRD_ACCOUNT] })]));
    const [f] = run(v011Input([outside, ...members], { receipts })).findings;
    expect(f).toMatchObject({ account: OTHER_ACCOUNT, facts: { shape: "external", external_accounts: 1 } });
    const hub = inSpoke(resource("sqs", "hub", [statement({ accounts: [ACCOUNT] })]));
    expect(run(v011Input([hub, ...members], { receipts })).findings).toEqual([]);
  });
});

describe("what scopes a grant", () => {
  const anyone = (c: Cond[]) =>
    one([resource("sqs", "q", [statement({ actions: ["sqs:SendMessage"], conditions: c })])]);

  it("accepts a positive operator on an organization or account key with a fixed value", () => {
    expect(anyone([ORG_ID])).toEqual([]);
    expect(anyone([{ op: "StringEquals", key: "aws:SourceAccount", values: ["h1"] }])).toEqual([]);
    expect(anyone([{ op: "ArnLike", key: "aws:SourceArn", values: ["h1"] }])).toEqual([]);
    expect(anyone([{ op: "ForAnyValue:StringEquals", key: "aws:PrincipalOrgPaths", values: ["h1"] }])).toEqual([]);
  });

  it("does not accept IfExists, a negated operator, Null, ForAllValues, a wildcard or a pattern value", () => {
    for (const op of ["StringEqualsIfExists", "StringNotEquals", "Null", "ForAllValues:StringEquals"]) {
      expect(anyone([{ op, key: "aws:PrincipalOrgID", values: ["h1"] }]), op).toHaveLength(1);
    }
    expect(anyone([{ op: "StringLike", key: "aws:PrincipalOrgID", values: ["*"] }])).toHaveLength(1);
    expect(anyone([{ op: "StringLike", key: "aws:PrincipalOrgID", values: ["wild:abc"] }])).toHaveLength(1);
    expect(anyone([{ op: "StringEquals", key: "aws:PrincipalOrgID", values: [] }])).toHaveLength(1);
  });

  it("does not accept a key that does not name a caller: a source address, a referer, a tag", () => {
    expect(anyone([{ op: "IpAddress", key: "aws:SourceIp", values: ["h1"] }])).toHaveLength(1);
    expect(anyone([{ op: "StringEquals", key: "aws:Referer", values: ["h1"] }])).toHaveLength(1);
  });

  it("a Deny to everyone under a negated scoping condition covers an Allow it refuses every action of", () => {
    const allow = statement({ actions: ["sns:Publish", "sns:Subscribe"] });
    const deny = (actions: string[], c: Cond) => statement({ effect: "Deny", actions, conditions: [c] });
    expect(one([resource("sns", "t", [allow, deny(["sns:*"], NOT_ORG)])])).toEqual([]);
    expect(one([resource("sns", "t", [allow, deny(["*"], NOT_ORG)])])).toEqual([]);
    expect(one([resource("sns", "t", [allow, deny(["sns:Publish", "sns:Subscribe"], NOT_ORG)])])).toEqual([]);
    // A Deny that covers only one of the two actions leaves the other open.
    expect(one([resource("sns", "t", [allow, deny(["sns:Publish"], NOT_ORG)])])).toHaveLength(1);
    // A Deny that is not conditioned on the caller's organization is no perimeter.
    expect(
      one([
        resource("sns", "t", [allow, deny(["sns:*"], { op: "Bool", key: "aws:SecureTransport", values: [false] })]),
      ]),
    ).toHaveLength(1);
    // A Deny for a named account (not everyone) is no perimeter.
    expect(one([resource("sns", "t", [allow, { ...deny(["sns:*"], NOT_ORG), Principal: { AWS: [] } }])])).toHaveLength(
      1,
    );
  });

  it("counts a Deny as perimeter only for everyone, on this resource, under nothing but negated scoping keys", () => {
    const allow = statement({ accounts: [OTHER_ACCOUNT], actions: ["sqs:*"] });
    const deny = statement({ effect: "Deny", actions: ["sqs:*"], conditions: [NOT_ORG] });
    const self = resource("sqs", "q", []).resource.stable_id_h;
    expect(one([resource("sqs", "q", [allow, deny])])).toEqual([]);
    expect(one([resource("sqs", "q", [allow, { ...deny, Resource: [self] }])])).toEqual([]);
    expect(one([resource("sqs", "q", [allow, { ...deny, Resource: [`wild:${self}`] }])])).toHaveLength(1);
    expect(one([resource("sqs", "q", [allow, { ...deny, NotResource: ["x"] }])])).toHaveLength(1);
    const { Resource: _r, ...unbounded } = deny;
    expect(one([resource("sqs", "q", [allow, unbounded])])).toHaveLength(1);
  });

  it("files every perimeter-Deny bypass shape", () => {
    expect(checks(one(bypassEstate()))).toEqual(["sqs_policy", "sqs_policy", "sqs_policy"]);
  });

  it("matches attacker-written action globs in linear time", () => {
    const elapsedCpuMs = startCpuTimer();
    const allow = statement({ actions: [`sqs:${"a".repeat(60)}`] });
    const deny = statement({ effect: "Deny", actions: [`sqs:${"*a".repeat(12)}*b`], conditions: [NOT_ORG] });
    expect(one([resource("sqs", "q", [allow, deny])])).toHaveLength(1);
    expect(elapsedCpuMs()).toBeLessThan(2000);
  });

  it("reports how many statements a scoping condition left alone", () => {
    const f = one([
      resource("sqs", "q", [
        statement({ actions: ["sqs:SendMessage"], conditions: [ORG_ID] }),
        statement({ accounts: [OTHER_ACCOUNT], actions: ["sqs:SendMessage"] }),
      ]),
    ]);
    expect(f[0]?.facts).toMatchObject({ shape: "external", scoped_statements: 1 });
  });
});

describe("V-011 from raw resource policies", () => {
  const policy = (shape: ShapeName, ...Statement: object[]) => {
    const doc = normalisePolicyDocument(JSON.stringify({ Statement }), "Policy", h);
    if (!doc) throw new Error("policy expected");
    expect(doc.dropped).toEqual([]);
    const r = resource(shape, "destination", []);
    return one([{ ...r, material: { ...r.material, Policy: doc.policy } }]);
  };
  const grant = (shape: ShapeName, Principal: object, Action: string | string[], Condition?: object) =>
    policy(shape, { Effect: "Allow", Principal, Action, Resource: "*", Condition });
  const source = (arn: string | string[]) => ({ ArnLike: { "AWS:SourceArn": arn } });
  const api = { Service: "apigateway.amazonaws.com" };
  const trail = { Service: "cloudtrail.amazonaws.com" };
  const logs = { Service: "logs.us-east-1.amazonaws.com" };
  const apiArn = `arn:aws:execute-api:us-east-1:${ACCOUNT}:abc123/*/GET/x`;
  const logsKey = "kms:EncryptionContext:aws:logs:arn";

  it("accepts the CloudTrail key policy only with the own-account trail context or a describe-only grant", () => {
    const key = "kms:EncryptionContext:aws:cloudtrail:arn";
    const arn = `arn:aws:cloudtrail:*:${ACCOUNT}:trail/*`;
    const base = { Effect: "Allow", Principal: trail, Resource: "*" };
    const generate = { ...base, Action: "kms:GenerateDataKey*", Condition: { StringLike: { [key]: arn } } };
    const describe = { ...base, Action: "kms:DescribeKey" };
    expect(policy("key", generate, describe)).toEqual([]);
    expect(policy("key", generate)).toEqual([]);
    expect(policy("key", describe)).toEqual([]);
    for (const findings of [
      grant("key", trail, generate.Action, { StringLike: { "aws:SourceArn": arn } }),
      grant("key", trail, generate.Action, { StringLike: { [key]: arn.replace(ACCOUNT, OTHER_ACCOUNT) } }),
      grant("key", trail, generate.Action, { StringLike: { [key]: [arn, arn.replace("trail/*", "*")] } }),
      grant("key", logs, generate.Action, generate.Condition),
      grant("key", logs, describe.Action),
      grant("key", { Service: [trail.Service, logs.Service] }, describe.Action),
      grant("key", trail, [describe.Action, generate.Action]),
      grant("key", trail, "kms:Describe*"),
    ]) {
      expect(findings).toMatchObject([{ facts: { check: "service_principal" }, severity: { assigned: "medium" } }]);
    }
    expect(checks(grant("key", { ...trail, AWS: OTHER_ACCOUNT }, describe.Action))).toEqual(["key_policy"]);
  });

  it("recognizes own-account service source patterns, named S3 buckets and KMS encryption contexts", () => {
    expect(grant("lambda", api, "lambda:InvokeFunction", source(apiArn))).toEqual([]);
    expect(
      grant("sqs", { Service: "s3.amazonaws.com" }, "sqs:SendMessage", source("arn:aws:s3:*:*:my-bucket")),
    ).toEqual([]);
    expect(
      grant("key", logs, "kms:Encrypt", {
        ArnEquals: { [logsKey]: `arn:aws:logs:us-east-1:${ACCOUNT}:log-group:app` },
      }),
    ).toEqual([]);
    expect(
      grant("key", logs, "kms:Encrypt", {
        ArnLike: { [logsKey]: `arn:aws:logs:us-east-1:${ACCOUNT}:log-group:*` },
      }),
    ).toEqual([]);
    expect(grant("key", trail, "kms:GenerateDataKey*", source(`arn:aws:cloudtrail:*:${ACCOUNT}:trail/*`))).toEqual([]);
  });

  it("requires an ARN operator to pin a wildcard source to the account", () => {
    const pattern = `arn:aws:lambda:*:${ACCOUNT}:*`;
    const check = (op: string, arn = pattern) =>
      checks(grant("sns", { Service: "lambda.amazonaws.com" }, "sns:Publish", { [op]: { "aws:SourceArn": arn } }));
    for (const op of ["ArnLike", "ArnEquals", "ForAnyValue:ArnLike"]) expect(check(op)).toEqual([]);
    for (const op of ["StringLike", "StringEquals", "ForAnyValue:StringLike"]) {
      expect(check(op)).toEqual(["service_principal"]);
    }
    expect(check("StringLike", `arn:aws:lambda:us-east-1:${ACCOUNT}:function:source`)).toEqual([]);
  });

  it("gives unscoped AWS services a separate medium check and leaves fixed canonical users alone", () => {
    for (const findings of [
      grant("sns", { Service: "events.amazonaws.com" }, "sns:Publish"),
      grant("bucket", { Service: "logdelivery.elasticloadbalancing.amazonaws.com" }, "s3:PutObject"),
      grant("bucket", trail, "s3:PutObject", { StringEquals: { "s3:x-amz-acl": "bucket-owner-full-control" } }),
    ]) {
      expect(findings).toMatchObject([
        {
          title: "AWS service grant lacks a source restriction",
          severity: { assigned: "medium", ceiling: "medium" },
          facts: { check: "service_principal", service_statements: 1 },
          exposure: { internet: false, external_principal: false },
        },
      ]);
      expect(copyFor(findings[0] as Finding).why).toContain("confused deputy");
    }
    expect(grant("bucket", { CanonicalUser: "a".repeat(64) }, "s3:GetObject")).toEqual([]);
  });

  it("keeps broad alternatives, optional conditions and unrelated accounts out of service scope", () => {
    for (const condition of [
      source([apiArn, "*"]),
      source(apiArn.replace(ACCOUNT, OTHER_ACCOUNT)),
      source("arn:aws:s3:*:*:my-*"),
      { ArnLikeIfExists: { "aws:SourceArn": apiArn } },
      { ArnNotLike: { "aws:SourceArn": apiArn } },
      { StringLike: { [logsKey]: "*" } },
    ]) {
      expect(grant("key", logs, "kms:Encrypt", condition)[0]?.facts.check).toBe("service_principal");
    }
    const both = { ...logs, AWS: OTHER_ACCOUNT };
    const findings = grant("key", both, "kms:Encrypt", { StringEquals: { [logsKey]: "app" } });
    expect(findings).toMatchObject([
      { facts: { check: "key_policy", external_accounts: 1 }, severity: { assigned: "high" } },
    ]);
    expect(checks(grant("key", both, "kms:Encrypt"))).toEqual(["key_policy", "service_principal"]);
  });
});

describe("principal forms and Deny case", () => {
  const raw = (principal: JsonValue, actions = ["sqs:SendMessage"]): Record<string, JsonValue> => ({
    Effect: "Allow",
    Action: actions,
    Resource: ["*"],
    Principal: principal,
  });

  it("distinguishes federated principals from anonymous access", () => {
    const principal = { Federated: [{ h: "a".repeat(32), kind: "oidc" }] };
    expect(one([resource("sqs", "named", [raw(principal)])])[0]).toMatchObject({
      facts: { shape: "external", public_statements: 0, external_principal_statements: 1 },
      exposure: { internet: false },
    });
    expect(one([resource("sqs", "star", [raw("*")])])[0]?.facts.shape).toBe("public");
    const exceptAll = { Effect: "Allow", Action: ["sqs:SendMessage"], NotPrincipal: "*" };
    expect(one([resource("sqs", "none", [exceptAll])])).toEqual([]);
    expect(
      one([resource("sqs", "most", [{ ...exceptAll, NotPrincipal: { Service: ["sns.amazonaws.com"] } }])])[0]?.facts
        .shape,
    ).toBe("public");
    // Scoped by a source condition, the same service grant is held to the named source.
    const scoped = {
      ...raw({ Service: ["sqs.amazonaws.com"] }),
      Condition: [{ op: "StringEquals", key: "aws:SourceArn", values: ["h1"] }],
    };
    expect(one([resource("sqs", "scoped-svc", [scoped])])).toEqual([]);
  });

  it("matches a perimeter Deny pattern case-insensitively on both sides", () => {
    const allow = statement({ accounts: [OTHER_ACCOUNT], actions: ["SNS:Publish"] });
    const deny = statement({ effect: "Deny", actions: ["sns:*"], conditions: [NOT_ORG] });
    expect(one([resource("sns", "t", [allow, deny])])).toEqual([]);
    const upperDeny = statement({ effect: "Deny", actions: ["SNS:*"], conditions: [NOT_ORG] });
    upperDeny.Principal = "*";
    const lowerAllow = statement({ accounts: [OTHER_ACCOUNT], actions: ["sns:Publish"] });
    expect(one([resource("sns", "t2", [lowerAllow, upperDeny])])).toEqual([]);
  });
});

describe("what is not judged", () => {
  it("skips a resource without a policy, an unread policy and a Deny-only policy", () => {
    expect(
      one([
        resource("lambda", "a", "absent"),
        resource("lambda", "b", "unread"),
        resource("lambda", "c", [statement({ effect: "Deny", accounts: [OTHER_ACCOUNT] })]),
        resource("lambda", "d", [statement({ accounts: ["not-an-account"] })]),
      ]),
    ).toEqual([]);
  });

  it("cites the policy and no policy text, name or handle", () => {
    const [f] = one([resource("sqs", "intake", [statement({ actions: ["sqs:SendMessage"] })])]);
    expect(f?.evidence[0]?.fields).toEqual(["material.Policy"]);
    expect(JSON.stringify(f)).not.toContain("intake");
  });
});

describe("the estates", () => {
  it("files the exposed, cross-account and scoped estates as the fixtures say", () => {
    expect(checks(one(exposedEstate()))).toEqual(["ecr_policy", "lambda_policy", "sqs_policy"]);
    expect(checks(one(crossAccountEstate()))).toEqual([
      "backup_policy",
      "bucket_policy",
      "key_policy",
      "secret_policy",
    ]);
    expect(one(scopedEstate())).toEqual([]);
  });
});

describe("coverage", () => {
  it("leaves one service's check UNOBSERVED when its own receipt failed, and judges the others", () => {
    const input = baseInput({
      evidence: exposedEstate(),
      receipts: [
        ...healthyReceipts(),
        receipt("sqs", { status: "FAILED", reason: "AccessDenied" }),
        receipt("lambda"),
        receipt("ecr"),
      ],
    });
    const { findings } = run(input);
    expect(checks(findings.filter((f) => f.state !== "UNOBSERVED"))).toEqual(["ecr_policy", "lambda_policy"]);
  });

  it("is UNOBSERVED, never clean, when no service receipt is present", () => {
    const { findings, skipped } = run(baseInput({ evidence: exposedEstate() }));
    expect(findings.filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
    expect(skipped).not.toEqual([]);
  });

  it("keeps a finding's fingerprint across runs and moves it with the resource", () => {
    const a = one([resource("sqs", "q", [statement({ actions: ["sqs:SendMessage"] })])]);
    const b = one([resource("sqs", "q", [statement({ actions: ["sqs:SendMessage", "sqs:DeleteMessage"] })])]);
    expect(a[0]?.fingerprint).toBe(b[0]?.fingerprint);
    const c = one([resource("sqs", "other", [statement({ actions: ["sqs:SendMessage"] })])]);
    expect(c[0]?.fingerprint).not.toBe(a[0]?.fingerprint);
  });
});
