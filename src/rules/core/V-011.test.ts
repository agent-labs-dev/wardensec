import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { diffEvidence } from "../../diff/evidence.js";
import { computeLifecycle } from "../../diff/lifecycle.js";
import type { EvidenceRecord, Finding, JsonValue } from "../../model/index.js";
import { normalisePolicyDocument } from "../../normalise/evidence.js";
import { PatternRegistry } from "../../normalise/globs.js";
import { copyFor } from "../../render/templates.js";
import { startCpuTimer } from "../../testing/__fixtures__/cpu-time.js";
import { ACCOUNT, baseInput, healthyReceipts, OTHER_ACCOUNT, receipt, resetCounters } from "../__fixtures__/estate.js";
import { orgsAccountRecord } from "../__fixtures__/V-008.js";
import { orgOrganizationRecord } from "../__fixtures__/V-009.js";
import { h, roleArn, roleRecord } from "../__fixtures__/V-010.js";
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
import { RULES, RULES_INTRODUCED_HERE, runDetection } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { BUCKET_ACTIONS } from "../shared/bucket-policy.js";
import { ELB_LOG_ACCOUNTS } from "../shared/elb-log-accounts.js";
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

describe("whose condition value it is", () => {
  const OWN_ORG = "o-exampleorg1";
  const OTHER_ORG = "o-stranger0001";
  const directory = [
    { ...orgOrganizationRecord(), material: { ...orgOrganizationRecord().material, Id_h: h(OWN_ORG) } },
    orgsAccountRecord(ACCOUNT),
    orgsAccountRecord(OTHER_ACCOUNT),
  ];
  interface Opts {
    shape?: ShapeName;
    posture?: boolean;
    evidence?: EvidenceRecord[];
    over?: Parameters<typeof v011Input>[1];
  }
  // One raw policy through the normaliser, judged with the names a full scan holds.
  const judge = (Statement: object[], o: Opts = {}): Finding[] => {
    const patterns = new PatternRegistry();
    const doc = normalisePolicyDocument(JSON.stringify({ Statement }), "Policy", h, ({ entry, raw }) =>
      patterns.add(entry, raw, h("destination")),
    );
    if (!doc) throw new Error("policy expected");
    expect(doc.dropped).toEqual([]);
    const r = resource(o.shape ?? "sqs", "destination", []);
    const evidence = [
      { ...r, material: { ...r.material, Policy: doc.policy } },
      ...(o.evidence ?? directory),
    ] as EvidenceRecord[];
    const ctx = buildRuleCtx(RuleCtxInput.parse(v011Input(evidence, o.over)));
    const iamPosture = {
      keyed: h,
      arn: () => undefined,
      pattern: (entry: string) => patterns.get(entry)?.raw,
      incomplete: () => false,
    };
    const out = runEngine([V011], o.posture === false ? ctx : { ...ctx, iamPosture }, "detect");
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    return out.findings;
  };
  const allow = (Principal: unknown, Condition?: object, Action = "sqs:SendMessage") => ({
    Effect: "Allow",
    Principal,
    Action,
    Resource: "*",
    Condition,
  });
  const deny = (Condition: object) => ({ Effect: "Deny", Principal: "*", Action: "sqs:*", Resource: "*", Condition });
  const account = (id: string) => ({ AWS: `arn:aws:iam::${id}:root` });
  const equals = (key: string, value: string | string[]) => ({ StringEquals: { [key]: value } });
  const shapes = (fs: readonly Finding[]) => fs.map((f) => [f.facts.check, f.facts.shape]);
  const EXTERNAL = [["sqs_policy", "external"]];

  it("files a grant held to an account outside the organization, whoever the principal names", () => {
    const [named] = judge([allow(account(THIRD_ACCOUNT), equals("aws:PrincipalAccount", THIRD_ACCOUNT))]);
    expect(named?.facts).toMatchObject({ shape: "external", external_accounts: 1, public_statements: 0 });
    expect(named?.severity.floor).toBe("high");
    for (const key of ["aws:PrincipalAccount", "aws:SourceAccount", "aws:SourceOwner"]) {
      const [f] = judge([allow("*", equals(key, [ACCOUNT, THIRD_ACCOUNT]))]);
      expect(f?.facts, key).toMatchObject({ shape: "external", external_accounts: 1, public_statements: 0 });
      expect(f?.exposure.internet, key).toBe(false);
      expect(JSON.stringify(f), key).not.toContain(h(THIRD_ACCOUNT));
    }
    // A number in the document is the same account.
    expect(shapes(judge([allow("*", { StringEquals: { "aws:PrincipalAccount": Number(THIRD_ACCOUNT) } })]))).toEqual(
      EXTERNAL,
    );
  });

  it("leaves the resource's own account, a member and a live known outside account alone", () => {
    for (const id of [ACCOUNT, OTHER_ACCOUNT]) {
      expect(judge([allow("*", equals("aws:PrincipalAccount", id))]), id).toEqual([]);
    }
    const known = (expires: string) => ({
      policy: { allowlists: { known_external_accounts: [{ id: THIRD_ACCOUNT, expires, reason: "partner" }] } },
    });
    const partner = [allow("*", equals("aws:PrincipalAccount", THIRD_ACCOUNT))];
    expect(judge(partner, { over: known("2027-01-01") })).toEqual([]);
    expect(shapes(judge(partner, { over: known("2026-01-01") }))).toEqual(EXTERNAL);
  });

  it("files a grant held to another organization and not one held to this one", () => {
    const [f] = judge([allow("*", equals("aws:PrincipalOrgID", OTHER_ORG))]);
    expect(f?.facts).toMatchObject({ shape: "external", public_statements: 0 });
    expect(judge([allow("*", equals("aws:PrincipalOrgID", OWN_ORG))])).toEqual([]);
    expect(judge([allow("*", equals("aws:SourceOrgID", OWN_ORG))])).toEqual([]);
  });

  it("keeps an organization condition as a scope while its own id is unread, and counts it", () => {
    const evidence = [orgsAccountRecord(ACCOUNT)];
    const held = allow("*", equals("aws:PrincipalOrgID", OTHER_ORG));
    expect(judge([held], { evidence })).toEqual([]);
    const [f] = judge([held, allow(account(THIRD_ACCOUNT))], { evidence });
    expect(f?.facts).toMatchObject({ shape: "external", scoped_statements: 1, org_id_unread_statements: 1 });
  });

  it("reads the organization a path pattern names", () => {
    const path = (value: string | string[]) =>
      judge([allow("*", { "ForAnyValue:StringLike": { "aws:PrincipalOrgPaths": value } })]);
    expect(path(`${OWN_ORG}/*`)).toEqual([]);
    expect(path([`${OWN_ORG}/r-ab12/ou-ab12-11111111/*`, `${OWN_ORG}/r-ab12/ou-ab12-22222222/`])).toEqual([]);
    expect(path(`${OTHER_ORG}/*`)).toHaveLength(1);
    for (const open of ["*", "o-*/r-ab12/*", "o-exampleorg?/*", `${OWN_ORG}*`]) {
      expect(shapes(path(open)), open).toEqual([["sqs_policy", "public"]]);
    }
  });

  it("places a caller ARN by the identities it read", () => {
    const held = [allow("*", { ArnEquals: { "aws:PrincipalArn": roleArn("worker") } })];
    expect(judge(held, { evidence: [...directory, roleRecord("worker")] })).toEqual([]);
    expect(judge([allow("*", { ArnEquals: { "aws:PrincipalArn": `arn:aws:iam::${OTHER_ACCOUNT}:root` } })])).toEqual(
      [],
    );
    const [f] = judge(held);
    expect(f?.title).toBe("Queue policy admits a caller this run could not identify");
    expect(f?.facts).toMatchObject({ shape: "unresolved", unknown_accounts: 1, public_statements: 0 });
    expect(f?.coverage_note).not.toContain("account list was not read");
    if (f === undefined) throw new Error("expected a finding");
    const copy = copyFor(f);
    expect(copy.what).toContain("matches no role or user this run read");
    for (const text of [copy.label, copy.what, copy.why, copy.fix, copy.agent]) {
      expect(text).not.toMatch(/account list|membership/);
    }
  });

  it("names the caller, not the directory, when both went unread and only a caller ARN is in doubt", () => {
    const receipts = (v011Input([]).receipts ?? []).filter((r) => r.collector !== "orgs");
    const caller = allow("*", { ArnEquals: { "aws:PrincipalArn": roleArn("worker") } });
    const [alone] = judge([caller], { evidence: [], over: { receipts } });
    expect(alone?.title).toBe("Queue policy admits a caller this run could not identify");
    const [both] = judge([caller, allow("*", equals("aws:PrincipalAccount", THIRD_ACCOUNT))], {
      evidence: [],
      over: { receipts },
    });
    expect(both?.title).toBe("Queue policy admits accounts whose organization membership was not read");
    expect(both?.coverage_note).toContain("account list was not read");
  });

  it("says membership was not read when the directory was not", () => {
    const receipts = (v011Input([]).receipts ?? []).filter((r) => r.collector !== "orgs");
    const held = [allow("*", equals("aws:PrincipalAccount", THIRD_ACCOUNT))];
    const [f] = judge(held, { evidence: [], over: { receipts } });
    expect(f?.title).toBe("Queue policy admits accounts whose organization membership was not read");
    expect(f?.facts).toMatchObject({ shape: "unresolved", external_accounts: 0, unknown_accounts: 1 });
    expect(f?.coverage_note).toContain("account list was not read");
    if (f === undefined) throw new Error("expected a finding");
    const copy = copyFor(f);
    expect(copy.what).toMatch(/organization/);
    expect(copy.what).not.toContain("matches no role or user this run read");
  });

  it("needs only one condition that holds the grant inside", () => {
    const both = { StringEquals: { "aws:PrincipalAccount": THIRD_ACCOUNT, "aws:SourceVpce": "vpce-1a2b3c4d" } };
    expect(judge([allow("*", both)])).toEqual([]);
  });

  it("owns a bucket or key held to an outside account, which is open to nobody else", () => {
    const outside = (key: string) => equals(key, THIRD_ACCOUNT);
    expect(shapes(judge([allow("*", outside("aws:PrincipalAccount"), "s3:GetObject")], { shape: "bucket" }))).toEqual([
      ["bucket_policy", "external"],
    ]);
    expect(shapes(judge([allow("*", outside("kms:CallerAccount"), "kms:Decrypt")], { shape: "key" }))).toEqual([
      ["key_policy", "external"],
    ]);
    expect(judge([allow("*", equals("kms:CallerAccount", ACCOUNT), "kms:Decrypt")], { shape: "key" })).toEqual([]);
    expect(judge([allow("*", undefined, "s3:GetObject")], { shape: "bucket" })).toEqual([]);
  });

  it("does not take a Deny that spares another organization or account as a perimeter", () => {
    const open = allow("*");
    const not = (key: string, value: string | string[]) => deny({ StringNotEquals: { [key]: value } });
    expect(judge([open, not("aws:PrincipalOrgID", OWN_ORG)])).toEqual([]);
    expect(judge([open, not("aws:PrincipalAccount", [ACCOUNT, OTHER_ACCOUNT])])).toEqual([]);
    expect(judge([open, not("aws:SourceVpce", "vpce-1a2b3c4d")])).toEqual([]);
    expect(judge([open, not("aws:PrincipalOrgID", [OWN_ORG, OTHER_ORG])])).toHaveLength(1);
    expect(judge([open, not("aws:PrincipalAccount", [ACCOUNT, THIRD_ACCOUNT])])).toHaveLength(1);
    expect(judge([open, deny({ "ForAnyValue:StringNotEquals": { "aws:PrincipalOrgID": OWN_ORG } })])).toHaveLength(1);
  });

  it("accepts a perimeter Deny that spares AWS's own calls, and not as a scope on a service grant", () => {
    const perimeter = (exempt: object) => deny({ StringNotEquals: { "aws:PrincipalOrgID": OWN_ORG }, ...exempt });
    const spares = perimeter({ BoolIfExists: { "aws:PrincipalIsAWSService": "false" } });
    expect(judge([allow("*"), spares])).toEqual([]);
    expect(judge([allow("*"), perimeter({ Bool: { "aws:ViaAWSService": "false" } })])).toEqual([]);
    // Alone it names no caller, and an unsigned request carries no PrincipalIsAWSService for a plain Bool to match.
    expect(judge([allow("*"), deny({ BoolIfExists: { "aws:PrincipalIsAWSService": "false" } })])).toHaveLength(1);
    expect(judge([allow("*"), perimeter({ Bool: { "aws:PrincipalIsAWSService": "false" } })])).toHaveLength(1);
    expect(judge([allow("*"), perimeter({ BoolIfExists: { "aws:ViaAWSService": "true" } })])).toHaveLength(1);
    const service = judge([allow({ Service: "events.amazonaws.com" }), spares]);
    expect(checks(service)).toEqual(["service_principal"]);
    expect(checks(judge([allow({ Service: "events.amazonaws.com", AWS: "*" }), spares]))).toEqual([
      "service_principal",
    ]);
  });

  it("judges an hourly run, which holds no names, as before", () => {
    const posture = false;
    expect(judge([allow("*", equals("aws:PrincipalAccount", THIRD_ACCOUNT))], { posture })).toEqual([]);
    expect(judge([allow("*", equals("aws:PrincipalOrgID", OTHER_ORG))], { posture })).toEqual([]);
    const path = { "ForAnyValue:StringLike": { "aws:PrincipalOrgPaths": `${OWN_ORG}/*` } };
    expect(judge([allow("*", path)], { posture })).toEqual([]);
    const named = { AWS: `arn:aws:iam::${THIRD_ACCOUNT}:root` };
    expect(judge([allow(named, path)], { posture })).toEqual([]);
    const paths = { "ForAnyValue:StringLike": { "aws:SourceOrgPaths": `${OWN_ORG}/*` } };
    expect(judge([allow({ Service: "delivery.logs.amazonaws.com" }, paths)], { posture })).toEqual([]);
    const open = { "ForAnyValue:StringLike": { "aws:PrincipalOrgPaths": "*" } };
    expect(judge([allow("*", open)], { posture })).toHaveLength(1);
  });
});

describe("load balancer access logs in a bucket", () => {
  const BUCKET = "alb-logs";
  const LOG_WRITER = ELB_LOG_ACCOUNTS["us-east-1"] as string;
  type Raw = Record<string, unknown>;
  const grant = (over: Raw = {}): Raw => ({
    Effect: "Allow",
    Principal: { AWS: `arn:aws:iam::${LOG_WRITER}:root` },
    Action: "s3:PutObject",
    Resource: `arn:aws:s3:::${BUCKET}/web/AWSLogs/${ACCOUNT}/*`,
    ...over,
  });
  const judgeAt = (
    Location: string | undefined,
    statements: Raw[],
    evidence: EvidenceRecord[] = [],
    over: Parameters<typeof v011Input>[1] = {},
  ) => {
    const doc = normalisePolicyDocument(JSON.stringify({ Statement: statements }), "Policy", h);
    if (!doc) throw new Error("policy expected");
    expect(doc.dropped).toEqual([]);
    const r = resource("bucket", BUCKET, []);
    const bucket = {
      ...r,
      resource: { ...r.resource, stable_id_h: h(BUCKET) },
      material: { ...r.material, Policy: doc.policy, ...(Location === undefined ? {} : { Location }) },
    } as EvidenceRecord;
    return run(v011Input([bucket, ...evidence], over)).findings;
  };
  const judge = (...args: Parameters<typeof judgeAt> extends [unknown, ...infer R] ? R : never) =>
    judgeAt("us-east-1", ...args);
  const HIGH = [{ severity: { floor: "high" }, facts: { check: "bucket_policy", shape: "external" } }];
  const trail = (bucket: string): EvidenceRecord => ({
    ...resource("sns", `trail-${bucket}`, "absent"),
    kind: "cloudtrail.trail",
    material: { S3BucketName_h: h(bucket) },
  });

  it("pins the closed list of AWS's own log accounts", () => {
    expect(ELB_LOG_ACCOUNTS).toEqual({
      "us-east-1": "127311923021",
      "us-east-2": "033677994240",
      "us-west-1": "027434742980",
      "us-west-2": "797873946194",
      "af-south-1": "098369216593",
      "ap-east-1": "754344448648",
      "ap-southeast-3": "589379963580",
      "ap-south-1": "718504428378",
      "ap-northeast-3": "383597477331",
      "ap-northeast-2": "600734575887",
      "ap-southeast-1": "114774131450",
      "ap-southeast-2": "783225319266",
      "ap-northeast-1": "582318560864",
      "ca-central-1": "985666609251",
      "eu-central-1": "054676820928",
      "eu-west-1": "156460612806",
      "eu-west-2": "652711504416",
      "eu-south-1": "635631232127",
      "eu-west-3": "009996457667",
      "eu-north-1": "897822967062",
      "me-south-1": "076674570225",
      "sa-east-1": "507241528517",
      "us-gov-west-1": "048591011584",
      "us-gov-east-1": "190560391635",
    });
  });

  it("files nothing for the grant the logs need, with or without the organization's account list", () => {
    expect(judge([grant()])).toEqual([]);
    expect(judge([grant({ Principal: { AWS: LOG_WRITER } })])).toEqual([]);
    expect(judge([grant({ Resource: `arn:aws:s3:::${BUCKET}/AWSLogs/${ACCOUNT}/*` })])).toEqual([]);
    const member = grant({ Resource: `arn:aws:s3:::${BUCKET}/AWSLogs/${OTHER_ACCOUNT}/*` });
    expect(judge([member], [orgsAccountRecord(ACCOUNT), orgsAccountRecord(OTHER_ACCOUNT)])).toEqual([]);
    const receipts = (v011Input([]).receipts ?? []).filter((r) => r.collector !== "orgs");
    expect(judge([grant()], [], { receipts })).toEqual([]);
    expect(judge([grant()], [trail("another-bucket")])).toEqual([]);
  });

  it.each([
    ["another action", { Action: ["s3:PutObject", "s3:GetObject"] }],
    ["an action pattern", { Action: "s3:Put*" }],
    ["an account that is not AWS's", { Principal: { AWS: `arn:aws:iam::${THIRD_ACCOUNT}:root` } }],
    [
      "an outside account beside AWS's",
      { Principal: { AWS: [LOG_WRITER, THIRD_ACCOUNT].map((a) => `arn:aws:iam::${a}:root`) } },
    ],
    ["the whole bucket", { Resource: `arn:aws:s3:::${BUCKET}/*` }],
    ["the whole bucket beside the log folder", { Resource: [grant().Resource, `arn:aws:s3:::${BUCKET}/*`] }],
    ["every account's log folder", { Resource: `arn:aws:s3:::${BUCKET}/AWSLogs/*` }],
    ["a pattern before the log folder", { Resource: `arn:aws:s3:::${BUCKET}/*/AWSLogs/${ACCOUNT}/*` }],
    [
      "the log folder of an account that is not ours",
      { Resource: `arn:aws:s3:::${BUCKET}/AWSLogs/${THIRD_ACCOUNT}/*` },
    ],
    ["another bucket's log folder", { Resource: `arn:aws:s3:::other/AWSLogs/${ACCOUNT}/*` }],
    ["everything", { Resource: "*" }],
    [
      "another kind of principal",
      { Principal: { AWS: LOG_WRITER, Federated: "arn:aws:iam::123456789012:saml-provider/x" } },
    ],
  ])("files %s", (_name, over) => {
    expect(judge([grant(over)])).toMatchObject(HIGH);
  });

  it("takes AWS's account only in the Region of the bucket", () => {
    for (const [region, account] of Object.entries(ELB_LOG_ACCOUNTS)) {
      const logs = [grant({ Principal: { AWS: `arn:aws:iam::${account}:root` } })];
      expect(judgeAt(region, logs), region).toEqual([]);
      for (const other of ["us-west-2", "eu-west-1"].filter((r) => r !== region))
        expect(judgeAt(other, logs), `${region} in ${other}`).toMatchObject(HIGH);
    }
    // A Region AWS gave no such account, one that is no Region, and a bucket whose Region was not read. Its record is
    // read from the home Region, which says nothing of where the bucket is.
    for (const location of ["eu-central-2", "constructor", "", undefined])
      expect(judgeAt(location, [grant()]), String(location)).toMatchObject(HIGH);
    const both = [LOG_WRITER, ELB_LOG_ACCOUNTS["us-west-2"]].map((a) => `arn:aws:iam::${a}:root`);
    expect(judge([grant({ Principal: { AWS: both } })])).toMatchObject(HIGH);
  });

  it("files the grant on a bucket a trail delivers to", () => {
    expect(judge([grant()], [trail(BUCKET)])).toMatchObject(HIGH);
  });

  it("still files another statement of the same policy", () => {
    const share = grant({ Principal: { AWS: THIRD_ACCOUNT }, Action: "s3:GetObject" });
    expect(judge([grant(), share])).toMatchObject([{ facts: { shape: "external", external_accounts: 1 } }]);
  });
});

describe("a public bucket policy behind RestrictPublicBuckets", () => {
  const open = statement({ actions: ["s3:GetObject"] });
  const write = statement({ accounts: [THIRD_ACCOUNT], actions: ["s3:PutObject"] });
  const service = (Condition?: Cond[]): Record<string, JsonValue> => ({
    ...statement({ actions: ["s3:PutObject"] }),
    Principal: { Service: ["delivery.logs.amazonaws.com"] },
    ...(Condition === undefined ? {} : { Condition }),
  });
  const block = (on = true) => ({ PublicAccessBlockConfiguration: { RestrictPublicBuckets: on } });
  const shared = (statements: Record<string, JsonValue>[], more: Record<string, JsonValue> = {}): EvidenceRecord => {
    const r = resource("bucket", "shared", statements);
    return { ...r, material: { ...r.material, ...more } };
  };
  const accountBlock = (account = ACCOUNT, on = true): EvidenceRecord => {
    const r = resource("bucket", "account", "absent");
    return { ...r, kind: "s3.account_pab", source: { ...r.source, account }, material: block(on) } as EvidenceRecord;
  };
  const HIGH = [{ severity: { floor: "high" }, facts: { check: "bucket_policy", shape: "external" } }];

  it("files no outside account, whichever level sets the block", () => {
    expect(one([shared([open, write])])).toMatchObject(HIGH);
    expect(one([shared([open, write], block())])).toEqual([]);
    expect(one([shared([open, write]), accountBlock()])).toEqual([]);
    const said = { PolicyStatus: { IsPublic: true } };
    expect(one([shared([write], said), accountBlock()])).toEqual([]);
    const federated = { ...write, Principal: { Federated: [{ h: h("saml"), kind: "saml" }] } };
    expect(one([shared([open, federated])])).toHaveLength(1);
    expect(one([shared([open, federated]), accountBlock()])).toEqual([]);
  });

  it("still files a policy that is not proven public, and a block that is off or another account's", () => {
    const refused = statement({ effect: "Deny", actions: ["s3:GetObject"] });
    expect(one([shared([write], block()), accountBlock()])).toMatchObject(HIGH);
    expect(one([shared([open, refused, write]), accountBlock()])).toMatchObject(HIGH);
    expect(one([shared([open, write], block(false)), accountBlock(ACCOUNT, false)])).toMatchObject(HIGH);
    expect(one([shared([open, write]), accountBlock(OTHER_ACCOUNT)])).toMatchObject(HIGH);
  });

  it("takes a policy for public whatever action it opens, and whatever other action a Deny names", () => {
    const refused = statement({ effect: "Deny", actions: ["s3:GetObject"] });
    for (const action of ["s3:GetObjectVersionAcl", "s3:RestoreObject", "s3:GetBucketCORS", "s3:NewerThanTheList"]) {
      const opened = statement({ actions: [action] });
      expect(one([shared([opened, write]), accountBlock()]), action).toEqual([]);
      expect(one([shared([opened, refused, write]), accountBlock()]), action).toEqual([]);
      const same = statement({ effect: "Deny", actions: [action] });
      expect(one([shared([opened, same, write]), accountBlock()]), action).toMatchObject(HIGH);
    }
  });

  const NEWER_ACTIONS = `
    AllowVendedLogDeliveryForResource GetBucketAbac GetBucketDefaultStorageClass ListTagsForResource PauseReplication
    PutBucketAbac PutBucketDefaultStorageClass TagResource UntagResource
    UpdateBucketMetadataAnnotationTableConfiguration UpdateBucketMetadataInventoryTableConfiguration
    UpdateBucketMetadataJournalTableConfiguration
    DeleteObjectAnnotation DeleteObjectVersionAnnotation GetIncompleteUpload GetObjectAnnotation
    GetObjectVersionAnnotation GetObjectVersionAnnotationForReplication ListObjectAnnotations
    ListObjectVersionAnnotations PutObjectAnnotation PutObjectVersionAnnotation ReplicateObjectAnnotation
    UpdateObjectEncryption`;
  it.each([
    "s3:GetObjectAnnot*",
    "s3:GetBucketAb*",
    ...NEWER_ACTIONS.trim()
      .split(/\s+/)
      .map((name) => `s3:${name.slice(0, -1)}*`),
  ])("knows the action a pattern open to everyone stands for: %s", (pattern) => {
    // A pattern that matches no known action opens nothing that can be weighed against the Denies.
    const opened = statement({ actions: [pattern] });
    const refused = (action: string) => statement({ effect: "Deny", actions: [action] });
    expect(one([shared([opened, write]), accountBlock()])).toEqual([]);
    expect(one([shared([opened, refused("s3:GetObject"), write]), accountBlock()])).toEqual([]);
    expect(one([shared([opened, refused(pattern), write]), accountBlock()])).toMatchObject(HIGH);
  });

  it("weighs a Deny on the bucket against a grant on everything as against one on the bucket", () => {
    const SITE = "arn:aws:s3:::shared";
    const everyone = (Effect: string, Action: string, Resource: string) => ({
      Effect,
      Principal: "*",
      Action,
      Resource,
    });
    const judge = (...Statement: object[]) => {
      const outside = { ...everyone("Allow", "s3:PutObject", `${SITE}/*`), Principal: { AWS: THIRD_ACCOUNT } };
      const Policy = normalisePolicyDocument({ Statement: [...Statement, outside] }, "Policy", h)?.policy as JsonValue;
      const r = shared([], { Policy });
      return one([{ ...r, resource: { ...r.resource, stable_id_h: h("shared") } }, accountBlock()]);
    };
    expect(BUCKET_ACTIONS.size).toBe(64);
    for (const action of ["s3:GetBucketAb*", ...BUCKET_ACTIONS])
      for (const on of ["*", SITE]) {
        expect(judge(everyone("Allow", action, on), everyone("Deny", action, SITE)), action).toMatchObject(HIGH);
        // A Deny on another bucket, or on the objects, leaves the bucket open.
        for (const other of ["arn:aws:s3:::other", `${SITE}/*`])
          expect(judge(everyone("Allow", action, on), everyone("Deny", action, other)), action).toEqual([]);
      }
  });

  it("still judges the AWS services, which the block lets through", () => {
    const behind = (...statements: Record<string, JsonValue>[]) => one([shared([open, ...statements]), accountBlock()]);
    expect(behind(service())).toMatchObject([{ facts: { check: "service_principal", service_statements: 1 } }]);
    const mixed = { ...service(), Principal: { ...(write.Principal as object), Service: ["sns.amazonaws.com"] } };
    expect(checks(behind(mixed as Record<string, JsonValue>))).toEqual(["service_principal"]);
    // Held to a source in an account that is not ours, by the names a full scan carries.
    const theirs: Cond = { op: "StringEquals", key: "aws:SourceAccount", values: [h(THIRD_ACCOUNT)] };
    const ctx = buildRuleCtx(RuleCtxInput.parse(v011Input([shared([open, write, service([theirs])]), accountBlock()])));
    const iamPosture = { keyed: h, arn: () => undefined, pattern: () => undefined, incomplete: () => false };
    expect(runEngine([V011], { ...ctx, iamPosture }, "detect").findings).toMatchObject([
      { facts: { check: "bucket_policy", shape: "external", external_accounts: 1, write: false } },
    ]);
  });
});

describe("a standing bucket finding on a day its bucket was not judged", () => {
  const share = statement({ accounts: [THIRD_ACCOUNT], actions: ["s3:GetObject"] });
  const bucket = resource("bucket", "shared", [share]);
  const [standing] = one([bucket]);
  const read = (policy: boolean): EvidenceRecord => {
    const { Policy: _unread, ...material } = bucket.material;
    return { ...bucket, material: { ...material, Reads: { policy } } };
  };
  const trails = (status: "OK" | "FAILED") =>
    receipt("cloudtrail-posture", status === "OK" ? {} : { status, reason: "AccessDenied" });
  const elsewhere = (over: Parameters<typeof receipt>[1]) =>
    receipt("cloudtrail-posture", { region: "eu-west-1", ...over });
  const logs = normalisePolicyDocument(
    JSON.stringify({
      Statement: [
        {
          Effect: "Allow",
          Principal: { AWS: ELB_LOG_ACCOUNTS["us-east-1"] },
          Action: "s3:PutObject",
          Resource: `arn:aws:s3:::shared/AWSLogs/${ACCOUNT}/*`,
        },
      ],
    }),
    "Policy",
    h,
  )?.policy as JsonValue;
  const delivers = {
    ...bucket,
    resource: { ...bucket.resource, stable_id_h: h("shared") },
    material: { ...bucket.material, Policy: logs, Location: "us-east-1" },
  } as EvidenceRecord;
  // The rows the lifecycle is told to hold instead of closing.
  const held = (evidence: EvidenceRecord[], ...posture: ReturnType<typeof receipt>[]): string[] => {
    const input = v011Input(evidence);
    const receipts = (input.receipts ?? []).filter((r) => r.collector !== "cloudtrail-posture");
    let out: string[] = [];
    runDetection({
      ctx: RuleCtxInput.parse({ ...input, receipts: [...receipts, ...posture], history: { baseline: [standing] } }),
      rules: [V011],
      lifecycle: (kept, _ctx, observation) => {
        out = [...(observation.unobserved ?? [])];
        return [...kept];
      },
    });
    return out;
  };

  it("is held while the policy is unread, and closes when the policy or the bucket is gone", () => {
    expect(held([read(false)])).toEqual([standing?.fingerprint]);
    expect(held([read(true)])).toEqual([]);
    expect(held([])).toEqual([]);
  });

  it("is held while its policy holds the load balancer grant and the trails are unread", () => {
    expect(held([delivers], trails("FAILED"))).toEqual([standing?.fingerprint]);
    expect(held([delivers])).toEqual([standing?.fingerprint]);
    expect(held([delivers], trails("OK"))).toEqual([]);
  });

  describe("on a trail of another account", () => {
    const trail = {
      ...resource("sns", "organization-trail", "absent"),
      kind: "cloudtrail.trail",
      material: { S3BucketName_h: h("shared") },
    } as EvidenceRecord;
    const theirs = { ...trail, source: { ...trail.source, account: OTHER_ACCOUNT } } as EvidenceRecord;
    const first = one([delivers, theirs]);
    const regions_by_account = { [ACCOUNT]: ["us-east-1"], [OTHER_ACCOUNT]: ["us-east-1"] };
    const other = (over: Parameters<typeof receipt>[1] = {}) =>
      receipt("cloudtrail-posture", { account: OTHER_ACCOUNT, ...over });
    // The next day's run, whose bucket account is healthy throughout.
    const nextOf = (
      planned: Record<string, string[]>,
      evidence: EvidenceRecord[],
      ...posture: ReturnType<typeof receipt>[]
    ) => {
      const input = v011Input(evidence);
      const all = [...(input.receipts ?? []), ...posture];
      const history = { baseline: first };
      const ctx = RuleCtxInput.parse({ ...input, receipts: all, regions_by_account: planned, history });
      const { receipts } = ctx;
      return runDetection({
        ctx,
        rules: [V011],
        lifecycle: (current, view, observation) =>
          computeLifecycle({
            now: view.clock.now,
            current,
            baseline: first,
            receipts,
            diff: diffEvidence({ current: evidence, baseline: [delivers, theirs], receipts }),
            needsOf: () => ["s3.bucket"],
            ...observation,
          }).findings,
      }).findings.filter((f) => f.rule_id === "V-011");
    };

    const next = (evidence: EvidenceRecord[], ...posture: ReturnType<typeof receipt>[]) =>
      nextOf(regions_by_account, evidence, ...posture);

    it("stays unobserved while that account's trails are unread", () => {
      expect(first).toMatchObject([{ facts: { check: "bucket_policy", shape: "external" } }]);
      const held = [{ fingerprint: first[0]?.fingerprint, state: "UNOBSERVED" }];
      expect(next([delivers], other({ status: "FAILED", reason: "AccessDenied" }))).toMatchObject(held);
      expect(next([delivers], other(), other({ region: "eu-west-1", status: "FAILED" }))).toMatchObject(held);
      // An account of the run with no receipt at all was not read either.
      expect(next([delivers])).toMatchObject(held);
    });

    it("stays unobserved until every planned Region of every account answered", () => {
      const held = [{ fingerprint: first[0]?.fingerprint, state: "UNOBSERVED" }];
      const planned = { ...regions_by_account, [OTHER_ACCOUNT]: ["us-east-1", "eu-west-1"] };
      const second = (over: Parameters<typeof receipt>[1] = {}) => other({ region: "eu-west-1", ...over });
      expect(nextOf(planned, [delivers], other())).toMatchObject(held);
      expect(nextOf(planned, [delivers], second())).toMatchObject(held);
      expect(nextOf(planned, [delivers], other(), second({ status: "FAILED" }))).toMatchObject(held);
      for (const answered of [second(), second({ status: "SKIPPED", reason: "ByPolicy" })])
        expect(nextOf(planned, [delivers], other(), answered)).toMatchObject([{ state: "RESOLVED" }]);
      // The bucket's own account is held to the same.
      const own = { ...regions_by_account, [ACCOUNT]: ["us-east-1", "eu-west-1"] };
      expect(nextOf(own, [delivers], other())).toMatchObject(held);
      expect(nextOf(own, [delivers], other(), second({ account: ACCOUNT }))).toMatchObject([{ state: "RESOLVED" }]);
    });

    it("stands while the trail is there, and closes once every account was read without it", () => {
      expect(next([delivers, theirs], other())).toMatchObject([{ state: "PERSISTING" }]);
      expect(next([delivers], other())).toMatchObject([{ state: "RESOLVED" }]);
      expect(next([delivers], other({ status: "SKIPPED", reason: "ByPolicy" }))).toMatchObject([{ state: "RESOLVED" }]);
    });
  });

  it("closes whatever the trails say when its policy was put right, and where the trail list was read", () => {
    const fixed = { ...bucket, material: { ...bucket.material, Policy: { Statement: [] } } } as EvidenceRecord;
    const skipped = elsewhere({ status: "SKIPPED", reason: "ByPolicy" });
    const lagging = elsewhere({ status: "PARTIAL", reason: "DeliveryLag" });
    for (const other of [skipped, lagging, trails("FAILED")]) expect(held([fixed], trails("OK"), other)).toEqual([]);
    for (const other of [skipped, lagging]) expect(held([delivers], trails("OK"), other)).toEqual([]);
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
