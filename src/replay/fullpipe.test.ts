import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { RawPage } from "../collectors/aws/types.js";
import type { Finding } from "../model/index.js";
import { advisoryOf, affectOf } from "../selfplay/vuln-feed.js";
import { seededRng } from "../testing/rng.js";
import { type FullPipeDay, type FullPipeRun, memoryStore, runFullPipeline } from "./fullpipe.js";

// the full-pipeline harness. Raw records, raw pages and raw cluster objects go in; findings and the receipts they stand
// on come out, through the run's own joins, normalisers, collector, differ, roll and rule engine. Every identifier
// below is synthetic.

const ACCOUNT = "123456789012";
const REGION = "us-east-1";
const CLUSTER = "test-cluster";
const DAY_MS = 86_400_000;
const T0 = Date.parse("2026-03-02T06:00:00Z");
const KEY = new Uint8Array(32).fill(9);
const ESTATE = {
  hub_account: ACCOUNT,
  accounts: [ACCOUNT],
  regions_by_account: { [ACCOUNT]: [REGION] },
  clusters: [{ account: ACCOUNT, region: REGION, name: CLUSTER }],
  fingerprint_key: KEY,
};
const RUN_IDS = ["01J0000000000000000000000A", "01J0000000000000000000000B", "01J0000000000000000000000C"];
const ADMIN = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
const PLANTED_KEY = "AKIAIOSFODNN7EXAMPLE";
const MINTED_KEY = "AKIAEXAMPLENEWKEY001";
const EVENT_ID = "5b1f0c2e-1d2a-4c3b-9e8f-0a1b2c3d4e5f";

function gaad(at: string, admin: boolean): RawPage {
  const body = {
    UserDetailList: [
      {
        UserName: "svc-api",
        UserId: "AIDAEXAMPLE0000000001",
        Arn: `arn:aws:iam::${ACCOUNT}:user/svc-api`,
        Path: "/",
        CreateDate: "2021-01-01T00:00:00.000Z",
        GroupList: [],
        AttachedManagedPolicies: [],
        UserPolicyList: admin
          ? [{ PolicyName: "admin-inline", PolicyDocument: encodeURIComponent(JSON.stringify(ADMIN)) }]
          : [],
      },
      {
        UserName: "alice",
        UserId: "AIDAEXAMPLE0000000002",
        Arn: `arn:aws:iam::${ACCOUNT}:user/alice`,
        Path: "/",
        CreateDate: "2021-06-01T00:00:00.000Z",
        GroupList: [],
        AttachedManagedPolicies: [],
        UserPolicyList: [],
      },
    ],
    GroupDetailList: [],
    RoleDetailList: [],
    Policies: [],
    IsTruncated: false,
  };
  return page("iam", "iam:GetAccountAuthorizationDetails", "global", at, body, 2);
}

function page(
  collector: RawPage["collector"],
  api: string,
  region: string,
  at: string,
  body: RawPage["body"],
  items: number,
): RawPage {
  return {
    collector,
    source: { api, account: ACCOUNT, region, page: 1, response_sha256: "0".repeat(64), request: {} },
    observed_at: at,
    items,
    body,
  };
}

function createAccessKey(at: string, eventId = EVENT_ID): Record<string, unknown> {
  return {
    eventVersion: "1.08",
    eventID: eventId,
    eventTime: at,
    eventName: "CreateAccessKey",
    eventSource: "iam.amazonaws.com",
    awsRegion: REGION,
    readOnly: false,
    sourceIPAddress: "203.0.113.10",
    userAgent: "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
    recipientAccountId: ACCOUNT,
    userIdentity: {
      type: "IAMUser",
      principalId: "AIDAEXAMPLE0000000002",
      arn: `arn:aws:iam::${ACCOUNT}:user/alice`,
      accountId: ACCOUNT,
      accessKeyId: "AKIAEXAMPLEALICE0001",
    },
    requestParameters: { userName: "svc-api" },
    responseElements: {
      accessKey: { accessKeyId: MINTED_KEY, status: "Active", userName: "svc-api", createDate: at },
    },
  };
}

function pod(): Record<string, unknown> {
  return {
    apiVersion: "v1",
    kind: "Pod",
    metadata: { name: "api-1", namespace: "default", uid: "pod-uid-1", resourceVersion: "1" },
    spec: {
      serviceAccountName: "default",
      containers: [
        {
          name: "api",
          image: "registry.example/api:1",
          env: [{ name: "AWS_ACCESS_KEY_ID", value: PLANTED_KEY }],
        },
      ],
    },
    status: { phase: "Running" },
  };
}

const iso = (ms: number): string => new Date(ms).toISOString();

function credentialReport(at: string): RawPage {
  const row = (user: string, arn: string): Record<string, string> => ({
    user,
    arn,
    user_creation_time: "2021-01-01T00:00:00+00:00",
    password_enabled: "false",
    mfa_active: "false",
    access_key_1_active: user === "svc-api" ? "true" : "false",
    access_key_2_active: "false",
  });
  const rows = [
    row("<root_account>", `arn:aws:iam::${ACCOUNT}:root`),
    row("svc-api", `arn:aws:iam::${ACCOUNT}:user/svc-api`),
    row("alice", `arn:aws:iam::${ACCOUNT}:user/alice`),
  ];
  return page("iam", "iam:GetCredentialReport", "global", at, { ReportFormat: "text/csv", Rows: rows }, rows.length);
}

function accessKeys(at: string, minted: boolean): RawPage {
  const keys = [
    { UserName: "svc-api", AccessKeyId: PLANTED_KEY, Status: "Active", CreateDate: "2026-01-01T00:00:00Z" },
  ];
  if (minted) keys.push({ UserName: "svc-api", AccessKeyId: MINTED_KEY, Status: "Active", CreateDate: at });
  return page("iam", "iam:ListAccessKeys", "global", at, { AccessKeyMetadata: keys }, keys.length);
}

function orgs(at: string): RawPage[] {
  const org = {
    Id: "o-exampleorg1",
    Arn: `arn:aws:organizations::${ACCOUNT}:organization/o-exampleorg1`,
    FeatureSet: "ALL",
    MasterAccountId: ACCOUNT,
    AvailablePolicyTypes: [{ Type: "SERVICE_CONTROL_POLICY", Status: "ENABLED" }],
  };
  const accounts = [{ Id: ACCOUNT, Name: "management", Status: "ACTIVE", State: "ACTIVE", JoinedMethod: "CREATED" }];
  const roots = [{ Id: "r-exmp", Name: "Root", PolicyTypes: [] }];
  return [
    page("orgs", "organizations:DescribeOrganization", "global", at, { Organization: org }, 1),
    page("orgs", "organizations:ListAccounts", "global", at, { Accounts: accounts }, 1),
    page("orgs", "organizations:ListRoots", "global", at, { Roots: roots }, 1),
  ];
}

function kubeSystem(): Record<string, unknown[]> {
  return {
    "/api/v1/nodes": [{ apiVersion: "v1", kind: "Node", metadata: { name: "node-1", uid: "node-uid-1" } }],
    "/api/v1/pods": [
      {
        apiVersion: "v1",
        kind: "Pod",
        metadata: { name: "coredns-1", namespace: "kube-system", uid: "pod-uid-0", resourceVersion: "1" },
        spec: { containers: [{ name: "coredns", image: "registry.example/coredns:1" }] },
        status: { phase: "Running" },
      },
    ],
  };
}

function base(id: string, at: number, opts: { admin?: boolean; minted?: boolean } = {}): FullPipeDay {
  return {
    run_id: id,
    pages: [
      gaad(iso(at), opts.admin === true),
      credentialReport(iso(at)),
      accessKeys(iso(at - 3600_000), opts.minted === true),
      ...orgs(iso(at)),
    ],
    k8s: { [CLUSTER]: kubeSystem() },
  };
}

// Day 0 quiet, day 1 the attack, day 2 the admin grant removed.
function days(): FullPipeDay[] {
  const d1 = T0 + DAY_MS;
  const attack = base(RUN_IDS[1] as string, d1, { admin: true, minted: true });
  const cluster = kubeSystem();
  return [
    base(RUN_IDS[0] as string, T0),
    {
      ...attack,
      trail: [createAccessKey(iso(d1 - 3600_000))],
      k8s: { [CLUSTER]: { ...cluster, "/api/v1/pods": [...(cluster["/api/v1/pods"] ?? []), pod()] } },
    },
    base(RUN_IDS[2] as string, d1 + DAY_MS, { minted: true }),
  ];
}

async function play(plan: readonly FullPipeDay[], seed = 7): Promise<FullPipeRun[]> {
  const store = memoryStore();
  const rng = seededRng(seed);
  const out: FullPipeRun[] = [];
  for (const [i, day] of plan.entries()) {
    out.push(await runFullPipeline({ estate: ESTATE, clock: { now: () => T0 + i * DAY_MS }, store, rng, day }));
  }
  return out;
}

const byRule = (run: FullPipeRun, rule: string): Finding[] => run.findings.filter((f) => f.rule_id === rule);
const live = (fs: readonly Finding[]): Finding[] => fs.filter((f) => f.state !== "UNOBSERVED");

describe("full-pipeline harness", () => {
  it("carries only active revocations across replay windows", async () => {
    const changed = (at: number, status: string) => ({
      ...createAccessKey(iso(at)),
      eventName: "UpdateAccessKey",
      requestParameters: { accessKeyId: MINTED_KEY, status },
      responseElements: null,
    });
    const use = (at: number) => {
      const raw = createAccessKey(iso(at), "5b1f0c2e-1d2a-4c3b-9e8f-0a1b2c3d4e6f");
      return { ...raw, userIdentity: { ...(raw.userIdentity as object), accessKeyId: MINTED_KEY } };
    };
    const [, revoked, active] = await play([
      { ...base(RUN_IDS[0] as string, T0), trail: [changed(T0 - 1000, "Inactive")] },
      { ...base(RUN_IDS[1] as string, T0 + DAY_MS), trail: [use(T0 + 1000), changed(T0 + 2000, "Active")] },
      { ...base(RUN_IDS[2] as string, T0 + 2 * DAY_MS), trail: [use(T0 + DAY_MS + 1000)] },
    ]);
    expect(live(byRule(revoked as FullPipeRun, "V-016"))).toHaveLength(1);
    expect(live(byRule(active as FullPipeRun, "V-016"))).toHaveLength(0);
  });

  it("turns a raw trail record into a NEW finding that cites the record's own tid", async () => {
    const [, attack] = await play(days());
    const v004 = live(byRule(attack as FullPipeRun, "V-004"));
    const minted = v004.find((f) => f.title === "Access key minted on another user");
    expect(minted?.state).toBe("NEW");
    expect(minted?.evidence.map((c) => c.ref)).toContain(`t/${EVENT_ID}`);
  });

  it("turns raw API pages into evidence through the run's joins, and a standing grant into a finding", async () => {
    const [quiet, attack] = await play(days());
    expect(quiet?.evidence.filter((r) => r.kind === "iam.user")).toHaveLength(2);
    expect(live(byRule(quiet as FullPipeRun, "V-010"))).toEqual([]);
    const v010 = live(byRule(attack as FullPipeRun, "V-010"));
    expect(v010.map((f) => f.state)).toEqual(["NEW"]);
  });

  it("reads raw Kubernetes objects through the collector, and an inline credential becomes a finding", async () => {
    const [, attack] = await play(days());
    expect(attack?.evidence.some((r) => r.kind === "k8s.pod")).toBe(true);
    expect(live(byRule(attack as FullPipeRun, "V-001")).length).toBeGreaterThan(0);
    // The value never leaves the normaliser: only its keyed hash does.
    expect(JSON.stringify(attack)).not.toContain(PLANTED_KEY);
  });

  it("writes a receipt for every planned scope, the cluster's from the collector itself", async () => {
    const [quiet] = await play(days().slice(0, 1));
    const keys = (quiet as FullPipeRun).receipts.map((r) => `${r.collector}|${r.region ?? r.cluster}`).sort();
    expect(keys).toEqual(
      [
        "cicd-identity|us-east-1",
        "cloudtrail-events|us-east-1",
        "cloudtrail-posture|us-east-1",
        "cognito|us-east-1",
        "ec2|us-east-1",
        "identity-center|us-east-1",
        "eks|us-east-1",
        "eks-audit|test-cluster",
        "guardduty|us-east-1",
        "iam|global",
        "k8s|test-cluster",
        "kms|us-east-1",
        "orgs|global",
        "rds|us-east-1",
        "s3|us-east-1",
        "secretsmanager|us-east-1",
        "sns|us-east-1",
        "sqs|us-east-1",
        "ssm-parameters|us-east-1",
        "cloudhsm|us-east-1",
        // the planned collectors of the grid did not plan, and the account's security contact.
        "account-contacts|global",
        "ai-surface|us-east-1",
        "backup|us-east-1",
        "config|us-east-1",
        "ecr|us-east-1",
        "lambda|us-east-1",
        "elb|us-east-1",
        "apigateway|us-east-1",
      ].sort(),
    );
    expect((quiet as FullPipeRun).receipts.every((r) => r.status === "OK")).toBe(true);
  });

  it("carries the board through the store: a removed grant RESOLVES the next day", async () => {
    const [, , after] = await play(days());
    expect(byRule(after as FullPipeRun, "V-010").map((f) => f.state)).toEqual(["RESOLVED"]);
  });

  it("holds a finding UNOBSERVED, never RESOLVED, when the scope it stands on was not read", async () => {
    const plan = days();
    plan[2] = {
      ...(plan[2] as FullPipeDay),
      scopes: [{ collector: "iam", account: ACCOUNT, scope: "global", outcome: "failed", reason: "AccessDenied" }],
    };
    const [, , after] = await play(plan);
    const iam = after?.receipts.find((r) => r.collector === "iam");
    expect(iam?.status).toBe("FAILED");
    expect(after?.evidence.some((r) => r.kind === "iam.user")).toBe(false);
    expect(byRule(after as FullPipeRun, "V-010").map((f) => f.state)).toEqual(["UNOBSERVED"]);
  });

  it("evaluates C3 from the iam pages it read, and gives a declared control FAIL its receipt effect", async () => {
    const plan = days().slice(0, 1);
    plan[0] = {
      ...(plan[0] as FullPipeDay),
      controls: [
        {
          collector: "cloudtrail-events",
          result: {
            control_id: "C2",
            scope: { account: ACCOUNT, region: REGION },
            status: "FAIL",
            observed: { matched: 0 },
            expected: { min_matched: 1 },
          },
        },
      ],
    };
    const [quiet] = await play(plan);
    const iam = quiet?.receipts.find((r) => r.collector === "iam");
    expect(iam?.controls.find((c) => c.control_id === "C3")?.status).toBe("PASS");
    const events = quiet?.receipts.find((r) => r.collector === "cloudtrail-events");
    expect(events?.status).toBe("SUSPECT_ZERO");
    expect(events?.controls.find((c) => c.control_id === "C2")?.status).toBe("FAIL");
  });

  it("names a record the normaliser refused instead of dropping it", async () => {
    const plan = days();
    plan[1] = { ...(plan[1] as FullPipeDay), trail: [{ eventID: "not-a-uuid", eventName: "CreateUser" }] };
    const [, attack] = await play(plan);
    expect(attack?.rejected).toEqual([
      expect.objectContaining({ reason: "Parse", kind: "cloudtrail.event", detail: "eventID is not a UUID" }),
    ]);
    expect(attack?.events).toEqual([]);
  });

  it("takes its time from the injected clock, never the wall", async () => {
    const [, attack] = await play(days());
    expect(attack?.now).toBe(iso(T0 + DAY_MS));
    for (const f of live(attack?.findings ?? [])) expect(f.last_seen).toBe(iso(T0 + DAY_MS));
  });

  it("replays byte for byte under the same seed, and runs every rule without an error", async () => {
    const a = await play(days(), 11);
    const b = await play(days(), 11);
    expect(JSON.stringify(b)).toBe(JSON.stringify(a));
    for (const run of a) expect(run.errors).toEqual([]);
  });

  // the vulnerability step. Inventory rows go through the real builders and normaliser, the real matcher and facts, and
  // the rules read the result; a day without a scanner leaves the vulnerability rules unread, never clean.
  describe("the vulnerability step", () => {
    const row = {
      resource: "i-0host0000000001",
      ecosystem: "deb" as const,
      distro: "ubuntu-24.04",
      name: "openssl",
      version: "3.0.13-0ubuntu3.1",
      source: "ssm" as const,
      captured_at: "2026-03-02T06:00:00Z" as const,
      reported_by: "instance" as const,
    };
    const usn = {
      identity: "purl:pkg:deb/ubuntu/openssl?distro=ubuntu-24.04",
      advisory: advisoryOf({
        id: "USN-9100-1",
        source: "ubuntu",
        first_in_feed: "2026-03-03T06:00:00Z",
        affects: [
          affectOf({ purl: "pkg:deb/ubuntu/openssl?distro=ubuntu-24.04" }, [
            { introduced: "0", fixed: "3.0.13-0ubuntu3.4" },
          ]),
        ],
      }),
    };

    it("turns a package row and a feed record into a V-046 finding that cites the row's own record", async () => {
      const [, attack] = await play([
        { run_id: RUN_IDS[0] as string, vulns: { feed: [], resources: [{ row }] } },
        { run_id: RUN_IDS[1] as string, vulns: { feed: [usn], resources: [{ row }] } },
      ]);
      const f = live(attack?.findings ?? []).filter((x) => x.rule_id === "V-046");
      expect(f.map((x) => x.title)).toContain("Known vulnerability in an installed package");
      const record = attack?.evidence.find((r) => r.kind === "sw.package");
      expect(record).toBeDefined();
      expect(f[0]?.evidence[0]?.ref).toBe(record?.eid);
    });

    it("a day that runs no scanner holds the vulnerability rules unread, not clean", async () => {
      const [, attack] = await play(days());
      expect(live(attack?.findings ?? []).filter((x) => x.rule_id === "V-046" || x.rule_id === "V-047")).toEqual([]);
      expect(attack?.evidence.some((r) => r.kind === "sw.package")).toBe(false);
    });
  });

  it("is shippable: it reads no file, network or wall clock, and imports nothing from the test tree", () => {
    const src = readFileSync(new URL("./fullpipe.ts", import.meta.url), "utf8");
    const imports = [...src.matchAll(/from "([^"]+)"/g)].map((m) => m[1] as string);
    for (const spec of imports) {
      expect(spec).not.toMatch(/__fixtures__|\/testing\/|^node:(fs|net|http|https|child_process)|aws-sdk/);
    }
    expect(src).not.toMatch(/Date\.now\(\)|new Date\(\)|Math\.random/);
  });
});
