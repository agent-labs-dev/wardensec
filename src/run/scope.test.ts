import { AccountClient, ListRegionsCommand } from "@aws-sdk/client-account";
import { DescribeClusterCommand, EKSClient, ListClustersCommand } from "@aws-sdk/client-eks";
import { DescribeOrganizationCommand, ListAccountsCommand, OrganizationsClient } from "@aws-sdk/client-organizations";
import { AssumeRoleCommand, GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ClientFactory } from "../aws/clients.js";
import { CredentialBroker, type HubSession } from "../aws/identity.js";
import { createObsLogger } from "../log.js";
import { RUN_ID } from "../model/__fixtures__/samples.js";
import { PolicyFile, WardenConfig } from "../model/config.js";
import { CollectorReceipt, expectedSkip } from "../model/receipt.js";
import { createRequestHandler } from "../net/http.js";
import {
  C7_MIN_REGIONS,
  COLLECTOR_PLACEMENT,
  clusterArn,
  planScope,
  residentHintFromToken,
  resolveAccounts,
  resolveOrg,
  resolveRegions,
  STATIC_REGIONS,
} from "./scope.js";
import { scopeOf } from "./scope-policy.js";
import { coverageOf } from "./stages.js";

const HUB = "123456789012";
const SPOKE = "210987654321";
const SPOKE2 = "333333333333";
const SUSPENDED = "444444444444";
const MGMT = "999999999999";
const HUB_ARN = `arn:aws:sts::${HUB}:assumed-role/Wardensec-Hub-ReadOnly/eks-reference-wardensec-abc123`;
const ISSUER = "https://oidc.eks.us-west-2.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE";

const sts = mockClient(STSClient);
const orgs = mockClient(OrganizationsClient);
const account = mockClient(AccountClient);
const eks = mockClient(EKSClient);
const log = createObsLogger({ level: "silent" });

const BASE = {
  state: { bucket: `wardensec-state-${HUB}-abcdefgh` },
  admission: { managers: ["system:serviceaccount:gitops:application-controller"] },
};

function config(extra: Record<string, unknown> = {}) {
  return WardenConfig.parse({ ...BASE, ...extra });
}

function deny(name = "AccessDenied", status = 403) {
  return Object.assign(new Error(name), { name, $fault: "client", $metadata: { httpStatusCode: status } });
}

function creds() {
  return {
    Credentials: {
      AccessKeyId: "ASIAX",
      SecretAccessKey: "s",
      SessionToken: "t",
      Expiration: new Date(Date.now() + 3540_000),
    },
  };
}

function regions(names: readonly string[]) {
  return { Regions: names.map((r) => ({ RegionName: r, RegionOptStatus: "ENABLED_BY_DEFAULT" as const })) };
}

function harness(cfg = config()) {
  const clients = new ClientFactory({ runId: RUN_ID, requestHandler: createRequestHandler({}) });
  const broker = new CredentialBroker({
    runId: RUN_ID,
    partition: "aws",
    stsRegion: "us-west-2",
    spokeRoleName: cfg.spoke_role_name,
    externalId: "6f1c2b3a-4d5e-4f60-8a9b-0c1d2e3f4a5b",
    clients,
    log,
    env: { AWS_CONTAINER_CREDENTIAL_FULL_URI: "http://169.254.170.23/v1/credentials" },
  });
  return { clients, broker, cfg };
}

function hub(overrides: Partial<HubSession> = {}): HubSession {
  return {
    kind: "hub",
    account: HUB,
    partition: "aws",
    arn: HUB_ARN,
    role_arn: `arn:aws:iam::${HUB}:role/Wardensec-Hub-ReadOnly`,
    session_name: "eks-reference-wardensec-abc123",
    identity_mode: "pod-identity",
    sts_region: "us-west-2",
    credentials: undefined,
    ...overrides,
  };
}

// A representative estate: hub + one spoke in a delegated org, 17 regions everywhere, one cluster in each account.
function referenceEstate() {
  sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
  sts.on(AssumeRoleCommand).resolves(creds());
  orgs.on(DescribeOrganizationCommand).resolves({ Organization: { Id: "o-abcdef1234", MasterAccountId: MGMT } });
  orgs
    .on(ListAccountsCommand)
    .resolvesOnce({
      Accounts: [
        { Id: HUB, Status: "ACTIVE" },
        { Id: SPOKE, Status: "ACTIVE" },
      ],
      NextToken: "n1",
    })
    .resolvesOnce({ Accounts: [{ Id: SUSPENDED, Status: "SUSPENDED" }] });
  account.on(ListRegionsCommand).resolves(regions(STATIC_REGIONS));
  eks.on(ListClustersCommand).resolves({ clusters: [] });
  eks.on(ListClustersCommand, { maxResults: 100, nextToken: undefined }).callsFake((_input, getClient) => {
    const region = getClient().config.region();
    return Promise.resolve(region).then((r) => ({ clusters: r === "us-west-2" ? ["reference-cluster"] : [] }));
  });
  eks
    .on(DescribeClusterCommand)
    .resolves({ cluster: { name: "reference-cluster", identity: { oidc: { issuer: ISSUER } } } });
}

beforeEach(() => {
  sts.reset();
  orgs.reset();
  account.reset();
  eks.reset();
});
afterEach(() => {
  sts.reset();
  orgs.reset();
  account.reset();
  eks.reset();
});

describe("resolveOrg", () => {
  it("a denied read leaves role and directory unobserved", async () => {
    const { clients } = harness();
    orgs.on(DescribeOrganizationCommand).rejects(deny("AccessDeniedException"));
    expect(await resolveOrg(clients, hub(), "none")).toMatchObject({
      management_account: null,
      org_id: null,
      accounts: null,
      errors: [{ api: "organizations:DescribeOrganization", code: "AccessDeniedException", count: 1 }],
    });
    expect(orgs.commandCalls(ListAccountsCommand)).toHaveLength(0);
  });

  it("resolves management when the hub is the management account, delegated when ListAccounts works", async () => {
    const { clients } = harness();
    orgs.on(DescribeOrganizationCommand).resolves({ Organization: { Id: "o-abcdef1234", MasterAccountId: HUB } });
    orgs.on(ListAccountsCommand).resolves({
      Accounts: [
        { Id: HUB, Status: "ACTIVE" },
        { Id: SPOKE, Status: "ACTIVE" },
      ],
    });
    const mgmt = await resolveOrg(clients, hub(), "auto");
    expect(mgmt).toMatchObject({ mode: "management", org_id: "o-abcdef1234", management_account: HUB, api_calls: 2 });
    expect(mgmt.accounts?.map((a) => a.id)).toEqual([HUB, SPOKE]);

    orgs.on(DescribeOrganizationCommand).resolves({ Organization: { Id: "o-abcdef1234", MasterAccountId: MGMT } });
    const delegated = await resolveOrg(clients, hub(), "auto");
    expect(delegated.mode).toBe("delegated");
    expect(delegated.issues).toEqual([]);
  });

  it("reports ORG_DELEGATION_MISSING for a member without delegation, naming the template", async () => {
    const { clients } = harness();
    orgs.on(DescribeOrganizationCommand).resolves({ Organization: { Id: "o-abcdef1234", MasterAccountId: MGMT } });
    orgs.on(ListAccountsCommand).rejects(deny("AccessDeniedException"));
    const r = await resolveOrg(clients, hub(), "delegated");
    expect(r.mode).toBe("member");
    expect(r.accounts).toBeNull();
    expect(r.errors).toEqual([{ api: "organizations:ListAccounts", code: "AccessDeniedException", count: 1 }]);
    expect(r.issues).toEqual([{ code: "ORG_DELEGATION_MISSING", detail: "infra/org/wardensec-org-delegation.json" }]);

    const configuredMember = await resolveOrg(clients, hub(), "member");
    expect(configuredMember.mode).toBe("member");
    expect(configuredMember.issues[0]?.code).toBe("ORG_DELEGATION_MISSING");
    expect(orgs.commandCalls(ListAccountsCommand)).toHaveLength(2);
  });

  it("treats AWSOrganizationsNotInUse as none and a denied DescribeOrganization as an expected-permission gap", async () => {
    const { clients } = harness();
    orgs.on(DescribeOrganizationCommand).rejects(deny("AWSOrganizationsNotInUseException", 400));
    expect((await resolveOrg(clients, hub(), "auto")).mode).toBe("none");
    const mismatch = await resolveOrg(clients, hub(), "delegated");
    expect(mismatch.mode).toBe("none");
    expect(mismatch.issues).toEqual([{ code: "COVERAGE_GAP", detail: "org_not_in_use" }]);

    orgs.on(DescribeOrganizationCommand).rejects(deny());
    const denied = await resolveOrg(clients, hub(), "auto");
    expect(denied.mode).toBe("member");
    expect(denied.issues.map((i) => i.code)).toEqual(["EXPECTED_PERMISSION_MISSING", "ORG_DELEGATION_MISSING"]);
    expect(denied.issues[0]?.actions).toEqual(["organizations:DescribeOrganization"]);
  });
});

describe("resolveAccounts", () => {
  const org = (
    accounts: { id: string; status: "ACTIVE" | "SUSPENDED" | "PENDING_CLOSURE" }[] | null,
    mode: "none" | "member" | "delegated" | "management" = "delegated",
  ) => ({
    configured: "auto" as const,
    mode,
    org_id: "o-abcdef1234",
    management_account: MGMT,
    accounts,
    api_calls: 0,
    errors: [],
    issues: [],
  });

  it("honors State across automatic and explicit selection, preserving an external account and unknown coverage", async () => {
    const { clients } = harness();
    orgs.on(DescribeOrganizationCommand).resolves({ Organization: { Id: "o-abcdef1234", MasterAccountId: MGMT } });
    const pending = "111111111111";
    const activating = "222222222222";
    const unknown = "555555555555";
    const outside = "666666666666";
    orgs.on(ListAccountsCommand).resolves({
      Accounts: [
        { Id: HUB, State: "ACTIVE" },
        { Id: SPOKE, Status: "ACTIVE" },
        { Id: SPOKE2, State: "CLOSED", Status: "ACTIVE" },
        { Id: SUSPENDED, State: "SUSPENDED" },
        { Id: pending, State: "PENDING_CLOSURE" },
        { Id: activating, State: "PENDING_ACTIVATION" },
        { Id: unknown },
      ],
    });
    const directory = await resolveOrg(clients, hub(), "auto");
    const auto = resolveAccounts(config(), directory, HUB);
    expect(auto.accounts.map((a) => a.id)).toEqual([HUB, SPOKE]);
    expect(auto.issues).toEqual(
      expect.arrayContaining([
        { code: "ACCOUNT_SUSPENDED", accounts: [SUSPENDED] },
        { code: "ACCOUNT_INACTIVE", accounts: [SPOKE2], detail: "CLOSED" },
        { code: "ACCOUNT_INACTIVE", accounts: [pending], detail: "PENDING_CLOSURE" },
        { code: "ACCOUNT_INACTIVE", accounts: [activating], detail: "PENDING_ACTIVATION" },
        { code: "COVERAGE_GAP", account: unknown, detail: "org_account_state_unknown" },
      ]),
    );
    const cfg = config({ accounts: [SPOKE, SPOKE2, SUSPENDED, pending, activating, outside].map((id) => ({ id })) });
    const explicit = resolveAccounts(cfg, directory, HUB);
    expect(explicit.accounts.map((a) => a.id)).toEqual([HUB, SPOKE, outside]);
    expect(explicit.issues).toContainEqual({ code: "ACCOUNT_NOT_IN_ORG", accounts: [outside] });
    expect(resolveAccounts(config({ accounts: [{ id: unknown }] }), directory, HUB).accounts.map((a) => a.id)).toEqual([
      HUB,
      unknown,
    ]);
    const partial = { ...directory, partial_accounts: directory.accounts ?? [], accounts: null };
    expect(resolveAccounts(cfg, partial, HUB).accounts).toEqual(explicit.accounts);
  });

  it("takes the org's active accounts for auto, hub first, and names suspended ones", () => {
    const r = resolveAccounts(
      config(),
      org([
        { id: SPOKE, status: "ACTIVE" },
        { id: HUB, status: "ACTIVE" },
        { id: SUSPENDED, status: "SUSPENDED" },
      ]),
      HUB,
    );
    expect(r.accounts).toEqual([
      { id: HUB, in_org: true },
      { id: SPOKE, in_org: true },
    ]);
    expect(r.issues).toEqual([{ code: "ACCOUNT_SUSPENDED", accounts: [SUSPENDED] }]);
  });

  it("flags org accounts missing from a configured list as COVERAGE_GAP and strangers as not in org", () => {
    const cfg = config({ accounts: [{ id: SPOKE, alias: "prod" }, { id: "555555555555" }] });
    const r = resolveAccounts(
      cfg,
      org([
        { id: HUB, status: "ACTIVE" },
        { id: SPOKE, status: "ACTIVE" },
        { id: SPOKE2, status: "ACTIVE" },
      ]),
      HUB,
    );
    expect(r.accounts).toEqual([
      { id: HUB, in_org: true },
      { id: SPOKE, alias: "prod", in_org: true },
      { id: "555555555555", in_org: false },
    ]);
    expect(r.issues).toEqual([
      { code: "COVERAGE_GAP", accounts: [SPOKE2], detail: "org_accounts_not_configured" },
      { code: "ACCOUNT_NOT_IN_ORG", accounts: ["555555555555"] },
    ]);
  });

  it("uses observed membership rather than the configured accounts", () => {
    const cfg = config({ org: { mode: "none" }, accounts: [{ id: SPOKE }] });
    expect(
      resolveAccounts(cfg, { ...org(null, "none"), org_id: null, management_account: null }, HUB).accounts.every(
        (a) => !a.in_org,
      ),
    ).toBe(true);
    const member = config({ org: { mode: "member" }, accounts: [{ id: SPOKE }] });
    const r = resolveAccounts(member, org(null, "member"), HUB);
    expect(r.accounts.map((a) => a.in_org)).toEqual([true, false]);
    expect(r.issues).toEqual([]);
  });
});

describe("resolveRegions", () => {
  it("drains ListRegions, passes C7 at 17 and narrows to a configured list with SKIPPED(ByPolicy)", async () => {
    const { clients, broker } = harness();
    sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
    await broker.hub();
    account
      .on(ListRegionsCommand)
      .resolvesOnce({ ...regions(STATIC_REGIONS.slice(0, 10)), NextToken: "n" })
      .resolvesOnce(regions(STATIC_REGIONS.slice(10)));
    const all = await resolveRegions(clients, broker, HUB, config());
    expect(all.source).toBe("ListRegions");
    expect(all.regions).toEqual([...STATIC_REGIONS].sort());
    expect(all.provisional).toBe(false);
    expect(all.control).toMatchObject({
      control_id: "C7",
      status: "PASS",
      observed: 17,
      expected: `>=${C7_MIN_REGIONS}`,
    });
    expect(all.api_calls).toBe(2);
    expect(account.commandCalls(ListRegionsCommand)[0]?.args[0].input.RegionOptStatusContains).toEqual([
      "ENABLED",
      "ENABLED_BY_DEFAULT",
    ]);

    account.on(ListRegionsCommand).resolves(regions(STATIC_REGIONS));
    const narrowed = await resolveRegions(clients, broker, HUB, config({ regions: ["us-east-1", "eu-west-1"] }));
    expect(narrowed.regions).toEqual(["eu-west-1", "us-east-1"]);
    expect(narrowed.skipped).toHaveLength(15);
    expect(narrowed.issues).toEqual([]);
  });

  it("reads only the regions the egress proxy admits and says every other one is a gap, not a failed read", async () => {
    const { clients, broker } = harness();
    sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
    await broker.hub();
    account.on(ListRegionsCommand).resolves(regions(STATIC_REGIONS));
    // An empty hub ProxiedRegions renders the home region alone.
    const r = await resolveRegions(clients, broker, HUB, config({ network: { egress_regions: ["us-west-2"] } }));
    expect(r.regions).toEqual(["us-west-2"]);
    expect(r.closed).toHaveLength(16);
    expect(r.skipped).toEqual([]);
    expect(r.issues).toHaveLength(16);
    expect(r.issues[0]).toEqual({ code: "COVERAGE_GAP", account: HUB, region: r.closed[0], detail: "egress_not_open" });
    // No list rendered (an older install): every enabled region is read, as before.
    const all = await resolveRegions(clients, broker, HUB, config());
    expect(all.regions).toHaveLength(17);
    expect(all.closed).toEqual([]);
  });

  it("falls back to the static list with PROVISIONAL and EXPECTED_PERMISSION_MISSING when denied", async () => {
    const { clients, broker } = harness();
    sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
    await broker.hub();
    account.on(ListRegionsCommand).rejects(deny("AccessDeniedException"));
    const r = await resolveRegions(clients, broker, HUB, config());
    expect(r.source).toBe("static");
    expect(r.regions).toEqual([...STATIC_REGIONS].sort());
    expect(r.provisional).toBe(true);
    expect(r.control.status).toBe("NA");
    expect(r.expected_actions_denied).toEqual(["account:ListRegions"]);
    expect(r.issues.map((i) => i.code)).toEqual(["EXPECTED_PERMISSION_MISSING", "PROVISIONAL"]);
    expect(r.errors).toEqual([{ api: "account:ListRegions", code: "AccessDeniedException", count: 1 }]);
  });

  it("retains opt-in home and configured regions on denial while respecting scope and egress", async () => {
    const { clients, broker } = harness();
    sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
    await broker.hub();
    account.on(ListRegionsCommand).rejects(deny("AccessDeniedException"));
    const home = "me-central-1";
    const all = await resolveRegions(clients, broker, HUB, config(), undefined, undefined, home);
    expect(all.regions).toEqual([...STATIC_REGIONS, home].sort());
    const explicit = config({
      regions: [home, "af-south-1", "ap-east-1", "us-east-1"],
      network: { egress_regions: [home, "af-south-1", "us-east-1"] },
    });
    const result = await resolveRegions(clients, broker, HUB, explicit, undefined, undefined, home);
    expect(result.regions).toEqual(["af-south-1", home, "us-east-1"]);
    expect(result.closed).toEqual(["ap-east-1"]);
    expect(result.provisional).toBe(true);
    account.on(ListRegionsCommand).resolves(regions(STATIC_REGIONS));
    expect((await resolveRegions(clients, broker, HUB, explicit, undefined, undefined, home)).regions).toEqual([
      "us-east-1",
    ]);
  });

  it("fails C7 below 17 regions, and stays static without a session", async () => {
    const { clients, broker } = harness();
    sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
    await broker.hub();
    account.on(ListRegionsCommand).resolves(regions(["us-east-1", "eu-west-1"]));
    const few = await resolveRegions(clients, broker, HUB, config());
    expect(few.control.status).toBe("FAIL");
    expect(few.provisional).toBe(true);
    expect(few.regions).toEqual(["eu-west-1", "us-east-1"]);
    const noSession = await resolveRegions(clients, broker, SPOKE, config());
    expect(noSession.source).toBe("static");
    expect(noSession.api_calls).toBe(0);
  });
});

describe("planScope", () => {
  it("plans a representative estate: org, spokes, regions, clusters, resident cluster and every cell", async () => {
    referenceEstate();
    const { clients, broker, cfg } = harness();
    const h = await broker.hub();
    const plan = await planScope({
      run_id: RUN_ID,
      config: cfg,
      hub: h,
      broker,
      clients,
      resident: { issuer: ISSUER },
      log,
    });

    expect(plan.org.mode).toBe("delegated");
    expect(plan.accounts.map((a) => [a.account, a.session, a.status])).toEqual([
      [HUB, "hub", "OK"],
      [SPOKE, "spoke", "OK"],
    ]);
    expect(plan.regions_by_account[HUB]).toHaveLength(17);
    expect(plan.regions_by_account[SPOKE]).toHaveLength(17);
    expect(plan.controls.map((c) => [c.control_id, c.status])).toEqual([
      ["C7", "PASS"],
      ["C7", "PASS"],
    ]);
    expect(plan.clusters).toEqual([
      { account: HUB, region: "us-west-2", name: "reference-cluster", resident: true, observation: "resident" },
      { account: SPOKE, region: "us-west-2", name: "reference-cluster", resident: false, observation: "aws" },
    ]);
    expect(plan.resident?.account).toBe(HUB);
    expect(plan.provisional).toBe(false);
    expect(plan.issues.map((i) => i.code)).toEqual(["ACCOUNT_SUSPENDED"]);

    const cellsOf = (collector: string, acct: string) =>
      plan.cells.filter((c) => c.collector === collector && c.account === acct);
    expect(cellsOf("iam", HUB)).toEqual([{ collector: "iam", account: HUB, region: "global", session: "hub" }]);
    expect(cellsOf("iam", SPOKE)[0]?.session).toBe("spoke");
    expect(cellsOf("orgs", HUB)).toHaveLength(1);
    expect(cellsOf("orgs", SPOKE)).toHaveLength(0);
    expect(cellsOf("s3", HUB)).toEqual([{ collector: "s3", account: HUB, region: "us-west-2", session: "hub" }]);
    expect(cellsOf("ec2", HUB)).toHaveLength(17);
    expect(cellsOf("accessanalyzer", HUB)).toHaveLength(17);
    expect(cellsOf("cloudtrail-events", SPOKE)).toHaveLength(17);
    // The home cluster's cell carries its own region and says it is read in process.
    expect(cellsOf("k8s", HUB)).toEqual([
      {
        collector: "k8s",
        account: HUB,
        region: "us-west-2",
        cluster: "reference-cluster",
        session: "hub",
        via: "in_process",
      },
    ]);
    expect(cellsOf("k8s", SPOKE)).toHaveLength(0);
    // Every discovered cluster gets an eks-audit cell in its own region, on its account's session, whether or not
    // anything reads it from inside (multi-cluster).
    expect(cellsOf("eks-audit", HUB)).toEqual([
      { collector: "eks-audit", account: HUB, region: "us-west-2", cluster: "reference-cluster", session: "hub" },
    ]);
    expect(cellsOf("eks-audit", SPOKE)).toEqual([
      { collector: "eks-audit", account: SPOKE, region: "us-west-2", cluster: "reference-cluster", session: "spoke" },
    ]);
    expect(plan.receipts).toHaveLength(1);
    expect(plan.receipts[0]).toMatchObject({
      collector: "k8s",
      account: SPOKE,
      cluster: "reference-cluster",
      status: "SKIPPED",
      reason: "NoInClusterReader",
    });
    // A receipt's scope is its cluster alone; the cell is where the region lives.
    expect(plan.receipts[0]?.region).toBeUndefined();
    expect(plan.watched.map((c) => [c.account, c.name, c.observation])).toEqual([[SPOKE, "reference-cluster", "aws"]]);
    for (const r of plan.receipts) expect(CollectorReceipt.safeParse(r).success).toBe(true);
    // 2 accounts x (iam + account-contacts + s3 + 24 regional x 17) + orgs + k8s + 2 eks-audit (identity-center,
    // ssm-parameters and secretsmanager joined the regional set;: config, lambda, sqs, sns, ecr and backup;:
    // cicd-identity and ai-surface;: cognito and cloudhsm, and the global account-contacts;: dataservices)
    expect(plan.cells).toHaveLength(2 * (1 + 1 + 1 + 24 * 17) + 1 + 1 + 2);
    expect(plan.api_calls).toBeGreaterThan(0);
    expect(plan.used_regions).toBe("auto");

    const coverage = coverageOf(plan, [], []);
    expect(coverage.accounts).toEqual([HUB, SPOKE]);
    expect(coverage.controls).toEqual({ pass: 2, fail: 0, na: 0 });
    expect(coverage.org_mode).toBe("delegated");
    // Both accounts hold a cluster of the same name, and both are counted: cluster_reads is keyed by
    // <account>/<region>/<cluster>, so neither can take the other's row.
    expect(Object.keys(coverage.cluster_reads).sort()).toEqual(
      [`${HUB}/us-west-2/reference-cluster`, `${SPOKE}/us-west-2/reference-cluster`].sort(),
    );
    expect(Object.values(coverage.cluster_reads).filter((r) => r.via === "none")).toHaveLength(2);
  });

  it("keeps a denied spoke in scope as FAILED(AccessDenied) receipts for every AWS collector", async () => {
    referenceEstate();
    sts.on(AssumeRoleCommand).rejects(deny());
    const { clients, broker, cfg } = harness();
    const h = await broker.hub();
    const plan = await planScope({
      run_id: RUN_ID,
      config: cfg,
      hub: h,
      broker,
      clients,
      resident: { issuer: ISSUER },
      log,
    });
    const failed = plan.accounts.find((a) => a.account === SPOKE);
    expect(failed).toMatchObject({ status: "FAILED", reason: "AccessDenied", error_code: "AccessDenied", regions: [] });
    expect(plan.regions_by_account[SPOKE]).toEqual([]);
    const receipts = plan.receipts.filter((r) => r.account === SPOKE);
    expect(receipts).toHaveLength(28);
    expect(new Set(receipts.map((r) => r.collector)).size).toBe(28);
    expect(receipts[0]).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      region: "global",
      errors: [{ api: "sts:AssumeRole", code: "AccessDenied", count: 1 }],
      expected_actions_denied: ["sts:AssumeRole"],
    });
    for (const r of receipts) expect(CollectorReceipt.safeParse(r).success).toBe(true);
    expect(plan.cells.some((c) => c.account === SPOKE)).toBe(false);
    expect(plan.issues).toContainEqual({ code: "COVERAGE_GAP", account: SPOKE, detail: "AssumeRole:AccessDenied" });
    expect(account.commandCalls(ListRegionsCommand)).toHaveLength(1);
  });

  it("marks coverage PROVISIONAL and skips excluded regions by policy when ListRegions is denied on a spoke", async () => {
    referenceEstate();
    const { clients, broker, cfg } = harness(config({ regions: ["us-east-1", "us-west-2"] }));
    const h = await broker.hub();
    const hubAccountClient = clients.client("account", { account: HUB, region: "us-east-1" });
    account
      .on(ListRegionsCommand)
      .callsFake((_input, getClient) =>
        getClient() === hubAccountClient
          ? Promise.resolve(regions(STATIC_REGIONS))
          : Promise.reject(deny("AccessDeniedException")),
      );
    const plan = await planScope({
      run_id: RUN_ID,
      config: cfg,
      hub: h,
      broker,
      clients,
      resident: { issuer: ISSUER },
      log,
    });
    expect(plan.provisional).toBe(true);
    expect(plan.accounts.find((a) => a.account === SPOKE)?.provisional).toBe(true);
    expect(plan.accounts.find((a) => a.account === HUB)?.provisional).toBe(false);
    expect(plan.controls.find((c) => c.scope.account === SPOKE)?.status).toBe("NA");
    expect(plan.issues.map((i) => i.code)).toEqual(
      expect.arrayContaining(["EXPECTED_PERMISSION_MISSING", "PROVISIONAL"]),
    );
    expect(plan.regions_by_account[HUB]).toEqual(["us-east-1", "us-west-2"]);
    const byPolicy = plan.receipts.filter((r) => r.reason === "ByPolicy");
    // 15 excluded regions x 20 regional collectors x 2 accounts (added three, six, two, two, one). The eighteenth,
    // `eks`, is the collector whose API enumerates clusters, and its skip in a config-excluded region is a different
    // fact from every other collector's: nobody knows what clusters are in there. It gets `ClustersNotEnumerated`,
    // which is NOT an expected skip, so the board carries it — config must not be able to delete clusters from the
    // denominator in silence.
    expect(byPolicy).toHaveLength(15 * 23 * 2);
    expect(byPolicy.every((r) => COLLECTOR_PLACEMENT[r.collector] === "regional")).toBe(true);
    const unenumerated = plan.receipts.filter((r) => r.reason === "ClustersNotEnumerated");
    expect(unenumerated).toHaveLength(15 * 2);
    expect(unenumerated.every((r) => r.collector === "eks" && r.status === "SKIPPED")).toBe(true);
    expect(unenumerated.every((r) => !expectedSkip(r))).toBe(true);
    expect(plan.cells.filter((c) => c.collector === "ec2")).toHaveLength(4);
  });

  it("reads management and members without broadening the scan", async () => {
    sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
    orgs.on(DescribeOrganizationCommand).resolves({ Organization: { Id: "o-abcdef1234", MasterAccountId: HUB } });
    orgs.on(ListAccountsCommand).resolves({ Accounts: [{ Id: HUB }, { Id: SPOKE }] });
    account.on(ListRegionsCommand).resolves(regions(STATIC_REGIONS));
    eks.on(ListClustersCommand).resolves({ clusters: [] });
    const { clients, broker, cfg } = harness(config({ org: { mode: "none" }, accounts: [{ id: HUB }] }));
    const h = await broker.hub();
    const plan = await planScope({ run_id: RUN_ID, config: cfg, hub: h, broker, clients, resident: {}, log });
    const { org } = plan;
    expect(org).toMatchObject({
      mode: "management",
      management_account: HUB,
      accounts: [{ id: HUB }, { id: SPOKE }],
    });
    expect(plan.accounts.map((a) => a.account)).toEqual([HUB]);
    expect(sts.commandCalls(AssumeRoleCommand)).toHaveLength(0);
    expect(plan.receipts.some((r) => r.collector === "orgs")).toBe(false);
    expect(plan.cells.some((c) => c.collector === "orgs")).toBe(true);
    orgs.on(DescribeOrganizationCommand).rejects(deny("AccessDeniedException"));
    const unread = await planScope({ run_id: RUN_ID, config: cfg, hub: h, broker, clients, resident: {}, log });
    expect(unread).toMatchObject({ org: { org_id: null, management_account: null, accounts: null } });
    expect(unread.accounts.map((a) => a.account)).toEqual([HUB]);
    expect(sts.commandCalls(AssumeRoleCommand)).toHaveLength(0);
    // An unresolved resident cluster plans no k8s cell at all. The fallback cell was previously named with
    // the literal string "resident", and that name reached every k8s stable_id and every eid: the day resolution
    // succeeded the whole k8s evidence set re-keyed. The issue is the record, and V-025 grades it HIGH.
    expect(plan.issues).toContainEqual({ code: "RESIDENT_CLUSTER_UNRESOLVED", account: HUB });
    expect(plan.cells.filter((c) => c.collector === "k8s")).toEqual([]);
    expect(plan.receipts.filter((r) => r.collector === "k8s")).toEqual([]);
  });

  it("honors aws.enabled=false (k8s only) and kubernetes.enabled=false (no k8s cells)", async () => {
    referenceEstate();
    const satellite = harness(
      config({ instance_id: "sat-1", aws: { enabled: false }, org: { mode: "none" }, accounts: [{ id: HUB }] }),
    );
    const h = await satellite.broker.hub();
    const k8sOnly = await planScope({
      run_id: RUN_ID,
      config: satellite.cfg,
      hub: h,
      broker: satellite.broker,
      clients: satellite.clients,
      resident: { name: "reference-cluster" },
      log,
    });
    expect(k8sOnly.cells.every((c) => c.collector === "k8s")).toBe(true);
    expect(k8sOnly.accounts).toHaveLength(1);
    expect(orgs.calls()).toHaveLength(0);
    expect(sts.commandCalls(AssumeRoleCommand)).toHaveLength(0);

    const noK8s = harness(config({ kubernetes: { enabled: false } }));
    const plan = await planScope({
      run_id: RUN_ID,
      config: noK8s.cfg,
      hub: await noK8s.broker.hub(),
      broker: noK8s.broker,
      clients: noK8s.clients,
      resident: { issuer: ISSUER },
      log,
    });
    expect(plan.cells.some((c) => c.collector === "k8s")).toBe(false);
    expect(plan.receipts.filter((r) => r.collector === "k8s").map((r) => r.reason)).toEqual(["ByPolicy", "ByPolicy"]);
    expect(plan.resident).toBeNull();
    expect(plan.issues.some((i) => i.code === "RESIDENT_CLUSTER_UNRESOLVED")).toBe(false);
  });

  it("resolves the resident cluster by ARN or name, reports IRSA, and records a denied ListClusters", async () => {
    referenceEstate();
    eks.on(ListClustersCommand).rejects(deny("AccessDeniedException"));
    eks.on(ListClustersCommand, { maxResults: 100, nextToken: undefined }).callsFake((_input, getClient) =>
      Promise.resolve(getClient().config.region()).then((r) => {
        if (r === "us-west-2") return { clusters: ["reference-cluster", "second-cluster"] };
        if (r === "eu-west-1") throw deny("AccessDeniedException");
        return { clusters: [] };
      }),
    );
    const { clients, broker, cfg } = harness(config({ identity: { mode: "irsa" } }));
    const h = await broker.hub();
    const arn = clusterArn("aws", { account: HUB, region: "us-west-2", name: "second-cluster" });
    const byArn = await planScope({
      run_id: RUN_ID,
      config: cfg,
      hub: h,
      broker,
      clients,
      resident: { cluster_arn: arn },
      log,
    });
    expect(byArn.resident?.name).toBe("second-cluster");
    expect(eks.commandCalls(DescribeClusterCommand)).toHaveLength(0);
    expect(byArn.issues).toContainEqual({ code: "IDENTITY_MODE_IRSA", account: HUB, detail: "pod-identity" });
    expect(
      byArn.issues.filter((i) => i.code === "EXPECTED_PERMISSION_MISSING" && i.region === "eu-west-1"),
    ).toHaveLength(2);

    const byName = await planScope({
      run_id: RUN_ID,
      config: cfg,
      hub: h,
      broker,
      clients,
      resident: { name: "reference-cluster" },
      log,
    });
    expect(byName.resident?.name).toBe("reference-cluster");
    const unknown = await planScope({
      run_id: RUN_ID,
      config: cfg,
      hub: h,
      broker,
      clients,
      resident: { name: "nope" },
      log,
    });
    expect(unknown.resident).toBeNull();
  });

  it("reads the resident issuer from a projected token and ignores anything else", () => {
    const payload = Buffer.from(
      JSON.stringify({ iss: ISSUER, sub: "system:serviceaccount:wardensec:wardensec" }),
    ).toString("base64url");
    expect(residentHintFromToken(`eyJhbGciOiJSUzI1NiJ9.${payload}.sig`)).toEqual({ issuer: ISSUER });
    const other = Buffer.from(JSON.stringify({ iss: "https://kubernetes.default.svc" })).toString("base64url");
    expect(residentHintFromToken(`h.${other}.s`)).toEqual({});
    expect(residentHintFromToken("not-a-jwt")).toEqual({});
    expect(residentHintFromToken("a.!!!.c")).toEqual({});
  });
});

describe("planScope — the log profile", () => {
  it("plans every cell the full run would, dials the profile's collectors and files the rest SKIPPED(ByProfile)", async () => {
    referenceEstate();
    const { clients, broker, cfg } = harness(config({ scan: { profile: "log" } }));
    const h = await broker.hub();
    const plan = await planScope({
      run_id: RUN_ID,
      config: cfg,
      hub: h,
      broker,
      clients,
      resident: { issuer: ISSUER },
      log,
    });
    // the trail's posture and the audit stream's hourly slices are read hourly too.
    expect([...new Set(plan.cells.map((c) => c.collector))].sort()).toEqual([
      "cloudtrail-events",
      "cloudtrail-posture",
      "ec2",
      "eks-audit",
      "guardduty",
    ]);
    const byProfile = plan.receipts.filter((r) => r.reason === "ByProfile");
    expect(byProfile.length).toBeGreaterThan(0);
    expect(byProfile.every((r) => r.status === "SKIPPED" && expectedSkip(r))).toBe(true);
    const skipped = new Set(byProfile.map((r) => r.collector));
    for (const c of ["iam", "s3", "kms", "k8s"]) expect(skipped.has(c as never), c).toBe(true);
    for (const c of ["cloudtrail-events", "cloudtrail-posture", "ec2", "eks-audit", "guardduty"])
      expect(skipped.has(c as never), c).toBe(false);
  });
});

// The signed scope, read at use, narrows where planning reads and deletes nothing.
describe("planScope under a signed watch scope", () => {
  const narrow = (over: Record<string, unknown>) => scopeOf(PolicyFile.parse({ scope: over }));

  it("skips an account left out, says so with SKIPPED(ByPolicy), and assumes no role into it", async () => {
    referenceEstate();
    const { clients, broker, cfg } = harness();
    const h = await broker.hub();
    const plan = await planScope({
      run_id: RUN_ID,
      config: cfg,
      hub: h,
      broker,
      clients,
      resident: { issuer: ISSUER },
      log,
      scope: narrow({ accounts: { mode: "except", accounts: [SPOKE] } }),
    });
    expect(plan.accounts.map((a) => a.account)).toEqual([HUB]);
    expect(plan.cells.some((c) => c.account === SPOKE)).toBe(false);
    const skipped = plan.receipts.filter((r) => r.account === SPOKE);
    expect(skipped.length).toBeGreaterThan(0);
    expect(skipped.every((r) => r.status === "SKIPPED" && r.reason === "ByPolicy")).toBe(true);
    expect(sts.commandCalls(AssumeRoleCommand)).toHaveLength(0);
  });

  it("never leaves out the hub account", async () => {
    referenceEstate();
    const { clients, broker, cfg } = harness();
    const h = await broker.hub();
    const plan = await planScope({
      run_id: RUN_ID,
      config: cfg,
      hub: h,
      broker,
      clients,
      resident: { issuer: ISSUER },
      log,
      scope: narrow({ accounts: { mode: "only", accounts: [SPOKE] } }),
    });
    expect(plan.accounts.map((a) => a.account)).toEqual([HUB, SPOKE]);
  });

  it("reads only the signed regions (and the global services' region), the rest SKIPPED(ByPolicy)", async () => {
    referenceEstate();
    const { clients, broker, cfg } = harness();
    const h = await broker.hub();
    const plan = await planScope({
      run_id: RUN_ID,
      config: cfg,
      hub: h,
      broker,
      clients,
      resident: { issuer: ISSUER },
      log,
      scope: narrow({ regions: { mode: "only", regions: ["us-west-2"] } }),
    });
    expect(plan.regions_by_account[HUB]).toEqual(["us-east-1", "us-west-2"]);
    expect(plan.receipts.some((r) => r.account === HUB && r.region === "eu-west-1" && r.reason === "ByPolicy")).toBe(
      true,
    );
  });

  it("leaves a cluster out as excluded, still counted, and never the cluster Warden runs in", async () => {
    referenceEstate();
    const { clients, broker, cfg } = harness();
    const h = await broker.hub();
    const plan = await planScope({
      run_id: RUN_ID,
      config: cfg,
      hub: h,
      broker,
      clients,
      resident: { issuer: ISSUER },
      log,
      scope: narrow({
        clusters: {
          mode: "except",
          clusters: [
            `arn:aws:eks:us-west-2:${SPOKE}:cluster/reference-cluster`,
            `arn:aws:eks:us-west-2:${HUB}:cluster/reference-cluster`,
          ],
        },
      }),
    });
    expect(plan.clusters.map((c) => [c.account, c.observation])).toEqual([
      [HUB, "resident"],
      [SPOKE, "excluded"],
    ]);
  });
});

it("plans opted-in EKS API reads only in own-network hosting", async () => {
  referenceEstate();
  const arn = `arn:aws:eks:us-west-2:${HUB}:cluster/reference-cluster`;
  const { clients, broker, cfg } = harness(config({ kubernetes: { enabled: false, remote_eks_arns: [arn] } }));
  const input = { run_id: RUN_ID, config: cfg, hub: await broker.hub(), broker, clients, resident: {}, log };
  const optedIn = await planScope({ ...input, own_network: true });
  expect(optedIn.cells.filter((cell) => cell.collector === "k8s")).toEqual([
    {
      collector: "k8s",
      account: HUB,
      region: "us-west-2",
      cluster: "reference-cluster",
      session: "hub",
      remote_eks_arn: arn,
    },
  ]);
  expect(
    optedIn.receipts.filter((receipt) => receipt.collector === "k8s").every((r) => r.reason === "NoInClusterReader"),
  ).toBe(true);
  const embedded = await planScope(input);
  expect(embedded.cells.some((cell) => cell.collector === "k8s")).toBe(false);
});
