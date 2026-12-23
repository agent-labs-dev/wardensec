import { AccountClient, ListRegionsCommand } from "@aws-sdk/client-account";
import { DescribeClusterCommand, EKSClient, ListClustersCommand } from "@aws-sdk/client-eks";
import { DescribeOrganizationCommand, ListAccountsCommand, OrganizationsClient } from "@aws-sdk/client-organizations";
import { AssumeRoleCommand, GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ClientFactory } from "../aws/clients.js";
import { CredentialBroker } from "../aws/identity.js";
import { createObsLogger } from "../log.js";
import { RUN_ID } from "../model/__fixtures__/samples.js";
import { WardenConfig } from "../model/config.js";
import { createRequestHandler } from "../net/http.js";
import { planScope, STATIC_REGIONS } from "./scope.js";

// (OBSERVABILITY-FIT 1.4): the places the account says it has are receipted evidence on the plan. One line per scoped
// account for account:ListRegions (enabled, covered and not covered regions, by name), one per scoped account and
// region for eks:ListClusters, each with how the call went.

const HUB = "123456789012";
const SPOKE = "210987654321";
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

function deny(name = "AccessDeniedException") {
  return Object.assign(new Error(name), { name, $fault: "client", $metadata: { httpStatusCode: 403 } });
}

function regions(names: readonly string[]) {
  return { Regions: names.map((r) => ({ RegionName: r, RegionOptStatus: "ENABLED_BY_DEFAULT" as const })) };
}

function estate(): void {
  sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
  sts.on(AssumeRoleCommand).resolves({
    Credentials: {
      AccessKeyId: "ASIAX",
      SecretAccessKey: "s",
      SessionToken: "t",
      Expiration: new Date(Date.now() + 3540_000),
    },
  });
  orgs.on(DescribeOrganizationCommand).resolves({ Organization: { Id: "o-abcdef1234", MasterAccountId: MGMT } });
  orgs.on(ListAccountsCommand).resolves({
    Accounts: [
      { Id: HUB, Status: "ACTIVE" },
      { Id: SPOKE, Status: "ACTIVE" },
    ],
  });
  account.on(ListRegionsCommand).resolves(regions(STATIC_REGIONS));
  eks.on(ListClustersCommand).callsFake(async (_input, getClient) => {
    const region = await getClient().config.region();
    return { clusters: region === "us-west-2" ? ["reference-cluster"] : [] };
  });
  eks
    .on(DescribeClusterCommand)
    .resolves({ cluster: { name: "reference-cluster", identity: { oidc: { issuer: ISSUER } } } });
}

async function plan(extra: Record<string, unknown> = {}) {
  const cfg = WardenConfig.parse({ ...BASE, ...extra });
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
  const hub = await broker.hub();
  return await planScope({ run_id: RUN_ID, config: cfg, hub, broker, clients, resident: { issuer: ISSUER }, log });
}

beforeEach(() => {
  for (const m of [sts, orgs, account, eks]) m.reset();
});
afterEach(() => {
  for (const m of [sts, orgs, account, eks]) m.reset();
});

describe("known places", () => {
  it("receipts each account's enabled regions and each account-region's cluster listing", async () => {
    estate();
    const p = await plan();
    expect(p.known_places.regions.map((r) => [r.account, r.api, r.status])).toEqual([
      [HUB, "account:ListRegions", "OK"],
      [SPOKE, "account:ListRegions", "OK"],
    ]);
    const hubRegions = p.known_places.regions.find((r) => r.account === HUB);
    expect(hubRegions?.enabled).toHaveLength(STATIC_REGIONS.length);
    expect(hubRegions?.not_covered).toEqual([]);
    // Every scoped account and region has its listing on the plan, not only the regions with clusters.
    expect(p.known_places.clusters).toHaveLength(2 * STATIC_REGIONS.length);
    expect(p.known_places.clusters.every((c) => c.api === "eks:ListClusters" && c.status === "OK")).toBe(true);
    expect(p.known_places.clusters.filter((c) => c.clusters > 0).map((c) => [c.account, c.region])).toEqual([
      [HUB, "us-west-2"],
      [SPOKE, "us-west-2"],
    ]);
  });

  it("names, by name, every enabled region the configured list leaves uncovered", async () => {
    estate();
    const p = await plan({ regions: ["us-east-1", "us-west-2"] });
    const hub = p.known_places.regions.find((r) => r.account === HUB);
    expect(hub?.covered).toEqual(["us-east-1", "us-west-2"]);
    expect(hub?.not_covered).toEqual(STATIC_REGIONS.filter((r) => r !== "us-east-1" && r !== "us-west-2").sort());
    expect([...(hub?.covered ?? []), ...(hub?.not_covered ?? [])].sort()).toEqual(hub?.enabled);
    // Clusters are listed only where the scan reads.
    expect(new Set(p.known_places.clusters.map((c) => c.region))).toEqual(new Set(["us-east-1", "us-west-2"]));
  });

  it("a refused ListRegions or ListClusters is receipted as DENIED, never as an empty place", async () => {
    estate();
    account.on(ListRegionsCommand).rejects(deny());
    eks.on(ListClustersCommand).rejects(deny());
    const p = await plan();
    expect(p.known_places.regions.every((r) => r.status === "DENIED")).toBe(true);
    // The static list stood in for the enabled regions.
    expect(p.known_places.regions[0]?.enabled).toEqual([...STATIC_REGIONS].sort());
    expect(p.known_places.clusters.length).toBeGreaterThan(0);
    expect(p.known_places.clusters.every((c) => c.status === "DENIED" && c.clusters === 0)).toBe(true);
  });
});
