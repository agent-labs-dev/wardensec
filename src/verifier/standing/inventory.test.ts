import { describe, expect, it, vi } from "vitest";
import { ACCT, OTHER_ACCT } from "../../rules/clauses/__fixtures__/trail.js";
import { inventoryHash, principalPin } from "../../rules/clauses/standing-inventory.js";
import { INSTALL_ID, VerifierWorld } from "../../testing/verifier-world.js";
import { installationParams, scan } from "./__fixtures__/inventory.js";
import { readStandingInventory } from "./inventory.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

const root = `wardensec/${INSTALL_ID}/`;
const arn = `arn:aws:iam::${OTHER_ACCT}:user/operator9`;
const unique_id = "AIDAEXAMPLEOPERATOR09";
const target = { kind: "user" as const, account: OTHER_ACCT, arn, unique_id };
const pin = principalPin(arn, unique_id);
const hubTrail = `arn:aws:cloudtrail:us-east-1:${ACCT}:trail/audit`;
const memberTrail = `arn:aws:cloudtrail:us-east-1:${OTHER_ACCT}:trail/audit`;
const rule = `arn:aws:events:us-east-1:${OTHER_ACCT}:rule/wardensec-trail`;

function world(extra: Record<string, unknown> = {}, change: Record<string, unknown> = {}, params = installationParams) {
  const w = new VerifierWorld({ params, held: "account", witness: false });
  const at = w.L.t;
  const data = scan(
    w,
    at,
    {
      consumers: [{ pin, used: false }],
      jewels: [OTHER_ACCT],
      rules: [rule],
      trails: [{ arn: hubTrail, group: `arn:aws:logs:us-east-1:${ACCT}:log-group:audit:*` }],
      ...extra,
    },
    change,
  );
  const read = (now = at) => readStandingInventory(w.aws().s3, w.state.name, root, data.state, data.accounts, now);
  return { w, read, at, ...data };
}

function requiredReceipts(account: string, regions: readonly string[]) {
  return [
    { account, collector: "iam", region: "global", status: "OK" },
    { account, collector: "s3", region: regions[0] ?? "us-east-1", status: "OK" },
    ...regions.flatMap((region) =>
      ["kms", "ec2", "lambda", "eks", "cicd-identity"].map((collector) => ({
        account,
        collector,
        region,
        status: "OK",
      })),
    ),
  ];
}

describe("standing inventory over versioned full runs", () => {
  it("binds signed parameters, exact identities and the accounts in the most recent complete run", async () => {
    const { read } = world();
    const inventory = await read();
    expect(inventory?.judge.management_account).toBe("999999999999");
    expect(inventory?.judge.crown_jewel_resource_accounts).toEqual([OTHER_ACCT]);
    expect(inventory?.judge.incomplete_coverage_accounts).toEqual([]);
    expect(inventory?.judge.workload_consumer(target)).toBe(false);
    expect(inventory?.judge.workload_consumer({ ...target, unique_id: "AIDAEXAMPLERECREATED1" })).toBeNull();
    expect(inventory?.install).toMatchObject({ trails: [hubTrail], rules: [rule] });
  });
  it("rejects stale or partial scans, wrong scope, missing accounts, conflicting pins and conflicting organization evidence", async () => {
    const s = world();
    expect(await s.read(s.at + 27 * 3_600_000)).toBeNull();
    for (const candidate of [
      world({}, { profile: "hourly" }),
      world({}, { state: "PARTIAL" }),
      world({}, { instance_id: "other" }),
      world({ scope: inventoryHash("other") }),
      world({}, { coverage: { accounts: [], receipts: [] } }),
      world({
        consumers: [
          { pin, used: true },
          { pin, used: false },
        ],
      }),
      world({ management: null }),
      world({ management: s.w.env.WD_HUB_ACCOUNT }),
      world({ management: "bad" }),
    ])
      expect(await candidate.read()).toBeNull();
  });
  it("refuses an extra version, a changed body, a newer uncommitted manifest, or an invalid objects list", async () => {
    const duplicate = world();
    duplicate.w.state.put(duplicate.name, JSON.stringify(duplicate.manifest));
    expect(await duplicate.read()).toBeNull();
    const altered = world();
    const held = altered.w.state.latest(altered.name);
    if (!held) throw new Error("no manifest");
    Object.assign(held, {
      body: Buffer.from(
        JSON.stringify({ ...altered.manifest, standing: { ...altered.manifest.standing, jewels: [] } }),
      ),
    });
    expect(await altered.read()).toBeNull();
    const newer = world();
    newer.w.state.put(newer.name.replace("01K", "01M"), "{}");
    expect(await newer.read()).toBeNull();
    const badList = world();
    const objKey = badList.name.replace(".manifest.json", ".objects.json");
    const objEntry = badList.w.state.latest(objKey);
    if (!objEntry) throw new Error("no objects");
    const list = JSON.parse(objEntry.body.toString("utf8")) as unknown[];
    const postKey = badList.name.replace(".manifest.json", ".post.json");
    badList.w.state.put(postKey, "{}");
    badList.w.state.put(postKey, "{}");
    Object.assign(objEntry, {
      body: Buffer.from(JSON.stringify([...list, { key: postKey, sha256: "d".repeat(64), bytes: 2 }])),
    });
    expect(await badList.read()).toBeNull();
  });
  it("will not adopt a namesake rule or an unapproved log destination", async () => {
    expect((await world({ rules: [`${rule}-other`] }).read())?.install).toBeNull();
    expect(
      (await world({ trails: [{ arn: hubTrail, group: `arn:aws:logs:us-east-1:${ACCT}:log-group:other` }] }).read())
        ?.install?.trails,
    ).toEqual([]);
  });
  it("binds only the hub trail when TrailLogGroupInAccount is true, never a member or cross-account trail", async () => {
    // Member account's own local trail with the same signed log group name does not bind.
    const memberLocal = world({
      trails: [{ arn: memberTrail, group: `arn:aws:logs:us-east-1:${OTHER_ACCT}:log-group:audit:*` }],
    });
    expect((await memberLocal.read())?.install?.trails).toEqual([]);
    // Member trail paired with hub log group does not bind.
    const cross = world({
      trails: [{ arn: memberTrail, group: `arn:aws:logs:us-east-1:${ACCT}:log-group:audit:*` }],
    });
    expect((await cross.read())?.install?.trails).toEqual([]);
    // Hub trail in a region different from its log group does not bind.
    const wrongRegion = world({
      trails: [{ arn: hubTrail, group: `arn:aws:logs:eu-west-1:${ACCT}:log-group:audit:*` }],
    });
    expect((await wrongRegion.read())?.install?.trails).toEqual([]);
    // TrailLogGroupInAccount=false binds zero trails even for the hub trail.
    const trailOff = installationParams.map((p) =>
      p.name === "TrailLogGroupInAccount" ? { ...p, shown: "false", value_sha256: inventoryHash("false") } : p,
    );
    expect((await world({}, {}, trailOff).read())?.install?.trails).toEqual([]);
    // Missing TrailLogGroupInAccount parameter binds zero trails.
    const trailMissing = installationParams.filter((p) => p.name !== "TrailLogGroupInAccount");
    expect((await world({}, {}, trailMissing).read())?.install?.trails).toEqual([]);
  });
  it("treats standalone single-account ECS and EKS expected skips and capped eks-audit as fully covered", async () => {
    const ecsParams = installationParams.map((p) =>
      p.name === "ManagementAccount" ? { ...p, shown: "false", value_sha256: inventoryHash("false") } : p,
    );
    const w = new VerifierWorld({ params: ecsParams, witness: false });
    const at = w.L.t;
    const hubTarget = {
      kind: "user" as const,
      account: ACCT,
      arn: `arn:aws:iam::${ACCT}:user/operator9`,
      unique_id,
    };
    const hubPin = principalPin(hubTarget.arn, hubTarget.unique_id);
    const ecsData = scan(
      w,
      at,
      {
        management: null,
        jewels: [],
        consumers: [{ pin: hubPin, used: false }],
        trails: [{ arn: hubTrail, group: `arn:aws:logs:us-east-1:${ACCT}:log-group:audit:*` }],
      },
      {
        coverage: {
          accounts: [ACCT],
          regions_by_account: { [ACCT]: ["us-east-1", "eu-west-1"] },
          organization: { role: "none" },
          unwatched: { accounts: [], regions: [], clusters: [] },
          receipts: [
            ...requiredReceipts(ACCT, ["us-east-1", "eu-west-1"]),
            { account: ACCT, collector: "orgs", region: "global", status: "SKIPPED", reason: "NoOrganization" },
            { account: ACCT, collector: "k8s", region: "global", status: "SKIPPED", reason: "ByPolicy" },
            { account: ACCT, collector: "eks-audit", cluster: "none", status: "SKIPPED", reason: "ByPolicy" },
          ],
        },
      },
    );
    const ecsInv = await readStandingInventory(w.aws().s3, w.state.name, root, ecsData.state, ecsData.accounts, at);
    expect(ecsInv?.judge.incomplete_coverage_accounts).toEqual([]);
    expect(ecsInv?.judge.crown_jewel_resource_accounts).toEqual([]);
    expect(ecsInv?.judge.workload_consumer(hubTarget)).toBe(false);

    // EKS shape: unread clusters, excluded clusters, and volume-capped eks-audit do not break coverage.
    const base = world();
    const eks = world(
      { jewels: [] },
      {
        coverage: {
          ...base.manifest.coverage,
          regions_by_account: { [ACCT]: ["us-east-1"], [OTHER_ACCT]: ["us-east-1", "eu-west-1"] },
          receipts: [
            ...requiredReceipts(ACCT, ["us-east-1"]),
            ...requiredReceipts(OTHER_ACCT, ["us-east-1", "eu-west-1"]),
            {
              account: OTHER_ACCT,
              collector: "k8s",
              cluster: "prod-a",
              status: "SKIPPED",
              reason: "NoInClusterReader",
            },
            { account: OTHER_ACCT, collector: "k8s", cluster: "sandbox", status: "SKIPPED", reason: "ByPolicy" },
            {
              account: OTHER_ACCT,
              collector: "eks-audit",
              cluster: "prod-a",
              cluster_region: "us-east-1",
              status: "PARTIAL",
              reason: "HighVolumeSkipped",
            },
          ],
        },
      },
    );
    const eksInv = await eks.read();
    expect(eksInv?.judge.incomplete_coverage_accounts).toEqual([]);
    expect(eksInv?.judge.crown_jewel_resource_accounts).toEqual([]);
    expect(eksInv?.judge.workload_consumer(target)).toBe(false);
  });
  it("marks incomplete coverage separately from crown jewels and returns null consumer on unwatched, missing or failed regions", async () => {
    const base = world();
    // Unwatched region
    const unwatched = world(
      { jewels: [] },
      {
        coverage: {
          ...base.manifest.coverage,
          unwatched: { accounts: [], regions: [{ account: OTHER_ACCT, region: "eu-west-1" }], clusters: [] },
        },
      },
    );
    const uInv = await unwatched.read();
    expect(uInv?.judge.workload_consumer(target)).toBeNull();
    expect(uInv?.judge.incomplete_coverage_accounts).toContain(OTHER_ACCT);
    expect(uInv?.judge.crown_jewel_resource_accounts).not.toContain(OTHER_ACCT);

    // Missing region receipt
    const missingRegion = world(
      { jewels: [] },
      {
        coverage: {
          ...base.manifest.coverage,
          regions_by_account: { [ACCT]: ["us-east-1"], [OTHER_ACCT]: ["us-east-1", "eu-west-1"] },
        },
      },
    );
    const mInv = await missingRegion.read();
    expect(mInv?.judge.workload_consumer(target)).toBeNull();
    expect(mInv?.judge.incomplete_coverage_accounts).toContain(OTHER_ACCT);
    expect(mInv?.judge.crown_jewel_resource_accounts).not.toContain(OTHER_ACCT);

    // Throttled, failed, or denied regional collector, or skipped required collector
    for (const badReceipt of [
      { account: OTHER_ACCT, collector: "ec2", region: "us-east-1", status: "PARTIAL", reason: "Throttled" },
      { account: OTHER_ACCT, collector: "lambda", region: "us-east-1", status: "FAILED", reason: "AccessDenied" },
      { account: OTHER_ACCT, collector: "kms", region: "us-east-1", status: "SKIPPED", reason: "ByPolicy" },
      { account: OTHER_ACCT, collector: "eks-audit", cluster: "prod", status: "PARTIAL", reason: "AccessDenied" },
    ]) {
      const broken = world(
        { jewels: [] },
        {
          coverage: {
            ...base.manifest.coverage,
            receipts: [...base.manifest.coverage.receipts, badReceipt],
          },
        },
      );
      const inv = await broken.read();
      expect(inv?.judge.workload_consumer(target)).toBeNull();
      expect(inv?.judge.incomplete_coverage_accounts).toContain(OTHER_ACCT);
      expect(inv?.judge.crown_jewel_resource_accounts).not.toContain(OTHER_ACCT);
    }
  });
  it("refuses a manifest whose seal does not recompute", async () => {
    expect(await world({}, { chain_hash: "c".repeat(64) }).read()).toBeNull();
  });
});
