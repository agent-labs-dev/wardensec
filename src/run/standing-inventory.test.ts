import { describe, expect, it, vi } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { a17ReadbackRecord } from "../authority/kernel/genesiscarry.js";
import type { EvidenceRecord } from "../model/evidence.js";
import { inventoryHash, principalPin } from "../rules/clauses/standing-inventory.js";
import { ACCOUNT } from "../testing/authority-ledger.js";
import { estate, K1 } from "../testing/defend-authority.js";
import type { OrgResolution } from "./scope.js";
import { type StandingCoverage, standingInventory } from "./standing-inventory.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

const user = { arn: `arn:aws:iam::${ACCOUNT}:user/operator9`, unique_id: "AIDAEXAMPLEOPERATOR09" };
const role = { arn: `arn:aws:iam::${ACCOUNT}:role/batch`, unique_id: "AROAEXAMPLEBATCH00001" };
const rule = `arn:aws:events:us-east-1:${ACCOUNT}:rule/wardensec-trail`;
const org = { api_calls: 1, errors: [], management_account: "999999999999" } as unknown as OrgResolution;
const coverage: StandingCoverage = {
  regions_by_account: { [ACCOUNT]: ["us-east-1"] },
  unwatched: { regions: [] },
  receipts: [
    { collector: "iam", account: ACCOUNT, region: "global", status: "OK" },
    { collector: "lambda", account: ACCOUNT, region: "us-east-1", status: "OK" },
  ],
};
const evidence = (kind: string, id: string, material: Record<string, unknown> = {}, asset_class = "none") =>
  ({
    kind,
    source: { account: ACCOUNT, region: "us-east-1" },
    resource: { stable_id_h: inventoryHash(id) },
    material,
    asset_class,
    fingerprints: {},
  }) as unknown as EvidenceRecord;

function signed() {
  const { L, a } = estate(true, {}, [], { witness: false });
  const start = L.t;
  const at = (days: number) => new Date(start + days * 86_400_000).toISOString().replace(".000Z", "Z");
  L.put(
    "defend.order",
    K1,
    {
      subtype: "managed",
      template: { id: "T3-escalation", version: 1, sha256: "a".repeat(64), release: "0.3.0-alpha.3" },
      scope: { accounts: [ACCOUNT], regions: ["us-east-1"] },
      exclude: { principals: [], paths: [] },
      protect: [],
      origin: { mode: "listed", roles: [role], users: [user] },
      caps: { per_hour: 6, per_activation: 3, live: 6 },
      class: "critical",
      box_s: 3600,
      undo: "box_end",
      not_before: at(0),
      rehearse_until: at(1),
      expires: at(20),
    },
    { key: a, created: start },
  );
  L.wait(3 * 86_400_000);
  const commitments = { ...L.input().commitments, a17_readback: a17ReadbackRecord(L.genesisHash as string) };
  return fold(L.input({ commitments }), L.now());
}

describe("the full run's standing-order inventory", () => {
  it("confirms exact signed identities, workload consumers, resource accounts and installed rule names", () => {
    const state = signed();
    const project = (records: EvidenceRecord[], cov: StandingCoverage | undefined = coverage) =>
      standingInventory(state, org, records, { keyed: inventoryHash, trails: {} }, cov);
    const records = [
      evidence("iam.user", user.unique_id, { Arn_h: inventoryHash(user.arn) }),
      evidence("iam.role", role.unique_id, { Arn_h: inventoryHash(role.arn) }),
      evidence("eks.nodegroup", "node", { nodeRole_h: inventoryHash(role.arn) }),
      evidence("events.rule", rule),
      evidence("events.rule", `${rule}-unrelated`),
      evidence("cloudtrail.trail", "trail", {}, "audit_log"),
    ];
    const facts = project(records);
    expect(facts?.consumers).toEqual(
      expect.arrayContaining([
        { pin: principalPin(user.arn, user.unique_id), used: false },
        { pin: principalPin(role.arn, role.unique_id), used: true },
      ]),
    );
    expect(facts?.rules).toEqual([rule]);
    expect(facts?.jewels).toEqual([]);
    expect(project([...records, evidence("s3.bucket", "logs", {}, "audit_log")])?.jewels).toEqual([ACCOUNT]);
    expect(project([evidence("iam.user", "new-id", { Arn_h: inventoryHash(user.arn) })])?.consumers).toEqual([]);
    expect(
      project([evidence("iam.user", user.unique_id, { Arn_h: inventoryHash(user.arn), IamJoinAmbiguous: true })])
        ?.consumers,
    ).toEqual([]);
    expect(
      standingInventory(state, { ...org, api_calls: 0 }, records, { keyed: inventoryHash, trails: {} }, coverage),
    ).toBeUndefined();
    // Without full regional coverage no origin is answered at all, so nothing can read unused on this run.
    expect(project(records, { ...coverage, unwatched: { regions: [{ account: ACCOUNT }] } })?.consumers).toEqual([]);
    expect(standingInventory(state, org, records, { keyed: inventoryHash, trails: {} })?.consumers).toEqual([]);
    expect(facts?.roles).toEqual([]);
  });

  it("emits consumer pins for standalone ECS and EKS receipt shapes and withholds them on real gaps", () => {
    const state = signed();
    const records = [
      evidence("iam.user", user.unique_id, { Arn_h: inventoryHash(user.arn) }),
      evidence("iam.role", role.unique_id, { Arn_h: inventoryHash(role.arn) }),
      evidence("eks.nodegroup", "node", { nodeRole_h: inventoryHash(role.arn) }),
    ];
    const baseReceipts = [
      { collector: "iam", account: ACCOUNT, region: "global", status: "OK" },
      { collector: "s3", account: ACCOUNT, region: "us-east-1", status: "OK" },
      ...["kms", "ec2", "lambda", "eks", "cicd-identity"].map((collector) => ({
        collector,
        account: ACCOUNT,
        region: "us-east-1",
        status: "OK",
      })),
    ];
    const expectedPins = expect.arrayContaining([
      { pin: principalPin(user.arn, user.unique_id), used: false },
      { pin: principalPin(role.arn, role.unique_id), used: true },
    ]);
    // Standalone ECS install: no organization, Kubernetes and EKS audit skipped by policy.
    const ecsCov: StandingCoverage = {
      regions_by_account: { [ACCOUNT]: ["us-east-1"] },
      unwatched: { regions: [] },
      receipts: [
        ...baseReceipts,
        { collector: "orgs", account: ACCOUNT, region: "global", status: "SKIPPED", reason: "NoOrganization" },
        { collector: "k8s", account: ACCOUNT, region: "global", status: "SKIPPED", reason: "ByPolicy" },
        { collector: "eks-audit", account: ACCOUNT, status: "SKIPPED", reason: "ByPolicy" },
      ],
    };
    expect(standingInventory(state, org, records, { keyed: inventoryHash, trails: {} }, ecsCov)?.consumers).toEqual(
      expectedPins,
    );

    // EKS install: unread clusters, excluded clusters, and volume-capped eks-audit stream.
    const eksCov: StandingCoverage = {
      regions_by_account: { [ACCOUNT]: ["us-east-1"] },
      unwatched: { regions: [] },
      receipts: [
        ...baseReceipts,
        { collector: "k8s", account: ACCOUNT, status: "SKIPPED", reason: "NoInClusterReader" },
        { collector: "k8s", account: ACCOUNT, status: "SKIPPED", reason: "ByPolicy" },
        { collector: "eks-audit", account: ACCOUNT, status: "PARTIAL", reason: "HighVolumeSkipped" },
      ],
    };
    expect(standingInventory(state, org, records, { keyed: inventoryHash, trails: {} }, eksCov)?.consumers).toEqual(
      expectedPins,
    );

    // Missing region receipt or failed/throttled/skipped required regional collector withholds consumer pins.
    for (const badCov of [
      { ...ecsCov, regions_by_account: { [ACCOUNT]: ["us-east-1", "eu-west-1"] } },
      {
        ...ecsCov,
        receipts: [
          ...baseReceipts,
          { collector: "ec2", account: ACCOUNT, region: "us-east-1", status: "PARTIAL", reason: "Throttled" },
        ],
      },
      {
        ...ecsCov,
        receipts: [
          ...baseReceipts,
          { collector: "lambda", account: ACCOUNT, region: "us-east-1", status: "FAILED", reason: "AccessDenied" },
        ],
      },
      {
        ...ecsCov,
        receipts: [
          ...baseReceipts,
          { collector: "s3", account: ACCOUNT, region: "us-east-1", status: "SKIPPED", reason: "ByPolicy" },
        ],
      },
    ]) {
      expect(standingInventory(state, org, records, { keyed: inventoryHash, trails: {} }, badCov)?.consumers).toEqual(
        [],
      );
    }
  });
});
