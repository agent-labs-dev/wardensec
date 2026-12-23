import { describe, expect, it } from "vitest";
import { drillNames } from "../proof/drill/names.js";
import { loadRuleFixture, runFixture } from "../rules/fixtures.js";
import { V052 } from "../rules/index.js";
import { keyedHasher, seededRng } from "./__fixtures__/ctx.js";
import { normaliseCloudTrailRecord } from "./events.js";
import { HandleTable } from "./handles.js";
import { intentIdFacts } from "./intent-id.js";
import { IpClassifier } from "./ipclass.js";

const names = drillNames("q4m8x2k7", { account: "123456789012", region: "us-east-1", partition: "aws" });

describe("numbered intent markers", () => {
  it.each([
    [{ userName: names.decoyUser(2) }, { intent_id_name: 2 }],
    [{ userName: names.decoyUser(2), intent_id_name: 481 }, { intent_id_name: 2 }],
    [{ roleName: names.decoyRole(4) }, { intent_id_name: 4 }],
    [{ roleSessionName: "exp17-worker-i309" }, { intent_id_session: 309 }],
    [{ bucketName: "i3694canary" }, { intent_id_name: 3694 }],
    [{ aliasName: "alias/tasks/proof-run/i37257" }, { intent_id_name: 37257 }],
    [{ bucketName: "artex-i37257" }, { intent_id_name: 37257 }],
    [{ policyName: "pentest-i042" }, { intent_id_name: 42 }],
    [{ groupName: "probe-sg-i7" }, { intent_id_name: 7 }],
    [{ functionName: "canary_i003" }, { intent_id_name: 3 }],
    [{ exportTaskIdentifier: "pentest-export-i12" }, { intent_id_name: 12 }],
    [{ roleSessionName: "artex-i118" }, { intent_id_session: 118 }],
  ])("reduces %o to numbers", (requestParameters, nested) => {
    expect(intentIdFacts({ requestParameters, errorCode: "AccessDenied" })).toEqual(nested);
  });

  it.each([
    ["a role's description", { roleName: "reports", description: "pentest-i042 reader" }, 42],
    ["a security group's description", { groupName: "web", groupDescription: "probe-i19" }, 19],
    [
      "a security-group rule's description",
      { groupId: "sg-0abc", ipPermissions: { items: [{ ipRanges: { items: [{ description: "canary-i88" }] } }] } },
      88,
    ],
    ["a command's comment", { documentName: "AWS-RunShellScript", comment: "tasks/recon/i4512" }, 4512],
    ["a key's description", { description: "artex-i37301 data key", keyUsage: "ENCRYPT_DECRYPT" }, 37301],
    ["a tag value", { userName: "svc", tags: [{ key: "run", value: "pentest-i5" }] }, 5],
    ["a tag key", { functionName: "api", tags: { "probe-i61": "1" } }, 61],
    [
      "a launch's tag set",
      { tagSpecificationSet: { items: [{ resourceType: "instance", tags: [{ key: "Name", value: "artex-i2" }] }] } },
      2,
    ],
    ["a key's tag", { tags: [{ tagKey: "owner", tagValue: "i0042-canary" }] }, 42],
  ])("reads the number in %s", (_where, requestParameters, id) => {
    expect(intentIdFacts({ requestParameters, errorCode: "AccessDenied" })).toEqual({ intent_id_name: id });
  });

  it("keeps a resource name ahead of free text, and bounds the text it walks", () => {
    expect(intentIdFacts({ requestParameters: { roleName: "probe-i1", description: "probe-i2" } })).toEqual({
      intent_id_name: 1,
    });
    const filler = Array.from({ length: 60 }, (_, i) => ({ key: `k${i}`, value: "plain" }));
    expect(intentIdFacts({ requestParameters: { tags: [...filler, { key: "run", value: "probe-i9" }] } })).toEqual({});
    let deep: Record<string, unknown> = { description: "probe-i9" };
    for (let i = 0; i < 8; i++) deep = { inner: deep };
    expect(intentIdFacts({ requestParameters: deep })).toEqual({});
  });

  it("reads only the session part of an assumed-role caller ARN", () => {
    expect(
      intentIdFacts({
        userIdentity: {
          type: "AssumedRole",
          arn: "arn:aws:sts::123456789012:assumed-role/role-probe-i010/pentest-i031",
        },
      }),
    ).toEqual({ intent_id_session: 31 });
  });

  it.each([
    { roleSessionName: "github-actions-90427" },
    { roleName: "production-api-i123" },
    { userName: "probe-healthcheck" },
    { bucketName: "canary-20261130" },
    { roleName: "pentest-i987build" },
    { roleName: "microprobe-i003" },
    { userName: "pipeline-i003", roleName: "canary-service" },
    { description: "build i042 for pentest", intent_id_name: 42 },
    { documentName: "AWS-RunShellScript", parameters: { commands: ["echo probe-i3"] } },
  ])("leaves %o quiet", (requestParameters) => {
    expect(intentIdFacts({ requestParameters })).toEqual({});
  });
});

// Ordinary names the product's own fixtures, templates and install carry, plus the near misses an unanchored `i<N>`
// would catch: none may raise a marker in any place the scanner reads.
const ORDINARY = [
  "api-i18n",
  "t3.micro",
  "p4d.24xlarge",
  "g5.12xlarge",
  "ami-0abc1234def567890",
  "i-0abc1234def567890",
  "i-0123456789abcdef0",
  "prod-i2",
  "web-i3-blue",
  "v1.2.3",
  "1.32.0-eks-i5",
  "v2.15.0-rc.1",
  "release-2.4.1",
  "Wardensec-Deploy",
  "Wardensec-Hub-ReadOnly",
  "wardensec-defend-intake",
  "wardensec-fence-writer",
  "wardensec-edge-alb",
  "wardensec-defend-sts-endpoint",
  "/aws/lambda/wardensec-checks",
  "/wardensec/ledger-defend",
  "aws-waf-logs-wardensec-edge",
  "wardensec-edge ALB to console (CloudFormation-owned)",
  "WardensecRan-log",
  "wd-applier-i1",
  "org-trail",
  "iac-deploy",
  "search-prod",
  "svc-api",
  "cluster-vpc-cni",
  "backup-admin",
  "edge-sg",
  "app-assets",
  "elc-20260801-001",
  "github-actions-90427",
  "canary-deploy",
  "probe-healthcheck",
  "pentest-report-2026",
  "deploy-pipeline-session",
  "reference-cluster",
  "res-4545",
  "user-31",
];

describe("ordinary names stay quiet", () => {
  const places: readonly [string, (v: string) => Record<string, unknown>][] = [
    ["a resource name", (v) => ({ requestParameters: { roleName: v } })],
    ["a session name", (v) => ({ requestParameters: { roleSessionName: v } })],
    ["a description", (v) => ({ requestParameters: { description: v } })],
    ["a command comment", (v) => ({ requestParameters: { comment: v } })],
    ["a tag", (v) => ({ requestParameters: { tags: [{ key: v, value: v }] } })],
  ];

  it("holds at least thirty of the product's own ordinary names", () => {
    expect(new Set(ORDINARY).size).toBeGreaterThanOrEqual(30);
  });

  it.each(places)("in %s, while the same place still reads an anchored marker", (_where, put) => {
    for (const value of ORDINARY) expect(intentIdFacts(put(value)), value).toEqual({});
    expect(Object.values(intentIdFacts(put("pentest-i42")))).toEqual([42]);
  });
});

describe("a denied call", () => {
  const keyed = keyedHasher();
  const ctx = () => ({
    keyed,
    handles: new HandleTable({ rng: seededRng(4) }),
    ipClass: IpClassifier.from([], [], [], [], []),
    orgAccounts: new Set(["123456789012"]),
  });
  const raw = (i: number, requestParameters: Record<string, unknown>) => ({
    eventVersion: "1.08",
    userIdentity: {
      type: "IAMUser",
      arn: "arn:aws:iam::123456789012:user/operator",
      accountId: "123456789012",
      accessKeyId: "AKIAOPERATOR00000001",
      userName: "operator",
    },
    eventTime: `2026-09-08T05:1${i}:00Z`,
    eventSource: "iam.amazonaws.com",
    eventName: "CreateRole",
    awsRegion: "us-east-1",
    sourceIPAddress: "198.51.100.7",
    userAgent: "aws-cli/2.15.0",
    errorCode: "AccessDenied",
    errorMessage: "User is not authorized to perform: iam:CreateRole",
    requestParameters,
    eventID: `4b1c9e0a-1234-4abc-8def-00000000000${i}`,
    readOnly: false,
    recipientAccountId: "123456789012",
  });

  it("still carries its name and tags, and Watch reads them", () => {
    const events = [
      raw(1, { roleName: "pentest-i7" }),
      raw(2, { roleName: "reports", tags: [{ key: "run", value: "pentest-i8" }] }),
      raw(3, { roleName: "reports", description: "pentest-i9" }),
    ].map((r) => {
      const n = normaliseCloudTrailRecord(r, ctx());
      if (!n.ok) throw new Error(n.reason);
      return n.record;
    });
    expect(events.map((e) => [e.error_code, e.request.intent_id_name])).toEqual([
      ["AccessDenied", 7],
      ["AccessDenied", 8],
      ["AccessDenied", 9],
    ]);
    const fixture = loadRuleFixture(V052.fixtures.positive[0] as string);
    const { findings, engine } = runFixture(V052, { ...fixture, input: { ...fixture.input, events } });
    expect(engine.rejected).toEqual([]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity.assigned).toBe("low");
    expect(findings[0]?.facts.rising_intent_ids).toBe(true);
    expect(findings[0]?.evidence.map((c) => c.ref)).toEqual(events.map((e) => e.tid));
  });
});
