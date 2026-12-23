import { describe, expect, it, vi } from "vitest";
import { defendConfig } from "../../authority/kernel/defend-on.js";
import { readDefendChoice, readDefendSettingsChange, readDeployAssumers } from "../../authority/kernel/genesiscarry.js";
import { defendStatus, signedDeployAssumers } from "../../authority/kernel/kinds/defend.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { estate, foldNow } from "../../testing/defend-authority.js";
import { protectedNowOf } from "../plan/churn.js";
import { userTarget } from "../testing/case-input.js";
import { buildProtectedSet, judgeProtection, type ProtectedSources } from "./protect.js";
import { deployAssumerSnapshot, deployAssumers, type RoleView, unsignedDeployAssumers } from "./protected.js";

// (item 2): protection at apply comes only from signed sets. The deploy-assumer set is snapshotted into genesis (and
// re-snapshotted by a later signed `defend.settings`); a policy planted later that names the deploy role's ARN is a
// live reading, which never protects.

const ACCOUNT = "111122223333";
const DEPLOY = { arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`, trust: { Statement: [] } as Json };
const passRole = (resource: string): Json => ({
  Statement: [{ Effect: "Allow", Action: "iam:PassRole", Resource: resource }],
});
const CI: RoleView = {
  arn: `arn:aws:iam::${ACCOUNT}:role/ci`,
  unique_id: "AROACIROLE0000000001",
  policies: [passRole(DEPLOY.arn)],
};
const OPS: RoleView = { arn: `arn:aws:iam::${ACCOUNT}:role/ops`, unique_id: "AROAOPSROLE000000001", policies: [] };
const PLANTED: RoleView = { ...OPS, policies: [passRole(DEPLOY.arn)] };

const sources = (deploy_assumers: readonly string[]): ProtectedSources => ({
  wardensec: [],
  deploy: [],
  installer: [],
  customer: [],
  breakglass: [],
  deploy_assumers,
  instances: [],
  buckets: [],
  k8s_uids: [],
});
const opsTarget = {
  cloud: "aws",
  account: ACCOUNT,
  region: "global",
  type: "iam.role",
  arn: OPS.arn,
  unique_id: OPS.unique_id,
} as never;

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

describe("the deploy-assumer snapshot", () => {
  it("names every role that may use the deploy role, sorted by unique id, roles only", () => {
    expect(deployAssumerSnapshot(DEPLOY, [PLANTED, CI])).toEqual([
      { arn: CI.arn, unique_id: CI.unique_id },
      { arn: OPS.arn, unique_id: OPS.unique_id },
    ]);
    expect(deployAssumerSnapshot(DEPLOY, [OPS])).toEqual([]);
  });

  it("is read by the kernel only as a sorted list of role ARNs and AROA ids", () => {
    const ok = deployAssumerSnapshot(DEPLOY, [CI, PLANTED]) as unknown as Json;
    expect(readDeployAssumers(ok)).toEqual(ok);
    expect(readDeployAssumers([])).toEqual([]);
    const ci = { arn: CI.arn, unique_id: CI.unique_id };
    const ops = { arn: OPS.arn, unique_id: OPS.unique_id };
    expect(readDeployAssumers([ops, ci])).toBeNull(); // unsorted
    expect(readDeployAssumers([ci, ci])).toBeNull();
    expect(
      readDeployAssumers([{ arn: `arn:aws:iam::${ACCOUNT}:user/u`, unique_id: "AIDAUSER000000000001" }]),
    ).toBeNull();
    expect(readDeployAssumers([{ ...ci, unique_id: "AIDACIROLE0000000001" }])).toBeNull();
    expect(readDeployAssumers([{ ...ci, extra: 1 }])).toBeNull();
    // A Defend choice carries it among its settings; a bad one refuses the choice.
    const choice = (deploy_assumers: Json): Json => ({
      classes: ["identity"],
      scope: { accounts: [ACCOUNT], clusters: [] },
      hold: [{ account_id: ACCOUNT, mode: "account" }],
      release_keyset_sha256: "9".repeat(64),
      settings: { deploy_assumers },
    });
    expect(readDefendChoice(choice([ci]))?.settings.other.deploy_assumers).toEqual([ci]);
    expect(readDefendChoice(choice([ops, ci]))).toBeNull();
  });

  it("rides in genesis's Defend choice, and a later signed defend.settings re-snapshots it", () => {
    const snap = deployAssumerSnapshot(DEPLOY, [CI]) as unknown as Json;
    const { L } = estate(true, { deploy_assumers: snap });
    const before = defendConfig(foldNow(L));
    expect(before).not.toBeNull();
    expect(signedDeployAssumers(before as never)).toEqual([{ arn: CI.arn, unique_id: CI.unique_id }]);
    // Genesis itself carries the snapshot, as signed.
    expect(foldNow(L).genesis?.defend?.settings.other.deploy_assumers).toEqual(snap);

    // A later signed defend.settings (applied, as the fold hands it over) replaces the snapshot.
    const next = deployAssumerSnapshot(DEPLOY, [CI, PLANTED]) as unknown as Json;
    const carried = foldNow(L).genesis?.defend;
    const change = readDefendSettingsChange({ deploy_assumers: next });
    if (carried === undefined || carried === null || change === null) throw new Error("unread");
    const status = defendStatus({
      carried: { defend: carried, effective: true },
      applied: [{ kind: "defend.settings", body_sha256: "e".repeat(64), at_ms: 1, change }],
      waiting: [],
      watch: { accounts: undefined, clusters: undefined },
    });
    const after = status.on;
    expect(signedDeployAssumers(after as never)?.map((x) => x.unique_id)).toEqual([CI.unique_id, OPS.unique_id]);
  });

  it("is absent until signed: then no role is protected as a deploy assumer", () => {
    const { L } = estate(true);
    expect(signedDeployAssumers(defendConfig(foldNow(L)) as never)).toBeNull();
  });
});

describe("a live reading never protects", () => {
  it("a planted iam:PassRole on the deploy role's ARN makes the live reading name the role, and nothing protects it", () => {
    const signed = deployAssumerSnapshot(DEPLOY, [CI, OPS]);
    expect(deployAssumers(DEPLOY, [CI, PLANTED])).toContain(OPS.unique_id);
    expect(unsignedDeployAssumers(DEPLOY, [CI, PLANTED], signed)).toEqual([OPS.unique_id]);
    // With no snapshot signed, every live assumer is unsigned.
    expect(unsignedDeployAssumers(DEPLOY, [CI, PLANTED], null)).toEqual([CI.unique_id, OPS.unique_id]);
    // Protection is built from the signed list alone: the planted role is not in it, at signing or now.
    const fromSigned = sources(signed.map((x) => x.unique_id));
    expect(protectedNowOf(opsTarget, fromSigned, fromSigned)).toBeNull();
    expect(judgeProtection(opsTarget, buildProtectedSet(fromSigned), {})).toBeNull();
  });

  it("a signed re-snapshot that adds the role does protect it, as protected_now", () => {
    const atSigning = sources([CI.unique_id]);
    const now = sources([CI.unique_id, OPS.unique_id]);
    expect(protectedNowOf(opsTarget, atSigning, now)).toBe("protected_deploy_assumers");
    // A role protected when the plan was signed was never planned: nothing changed since signing.
    expect(protectedNowOf(opsTarget, now, now)).toBeNull();
  });
});

describe("squatted names and offspring", () => {
  const cache = userTarget("wardensec-cache-7");
  const none = buildProtectedSet(sources([]));

  it("an identity a case actor made after T0 is offspring, contained even with a name like ours", () => {
    expect(judgeProtection(cache, none, { offspring: true })).toBeNull();
    expect(judgeProtection(cache, none, { marker_keys: ["wardensec:owner"], offspring: true })).toBeNull();
  });

  it("squatted_name still refuses an identity that existed before T0 or that someone else made", () => {
    expect(judgeProtection(cache, none, {})).toBe("squatted_name");
    expect(judgeProtection(cache, none, { offspring: false })).toBe("squatted_name");
  });

  it("protection by signed id is decided first, offspring or not", () => {
    const set = buildProtectedSet({ ...sources([]), wardensec: [String(cache.unique_id)] });
    expect(judgeProtection(cache, set, { offspring: true })).toBe("protected_target");
  });
});
