import { describe, expect, it } from "vitest";
import { renderFinding as renderCliFinding } from "../cli/show.js";
import { renderFinding } from "../console/pages/finding.js";
import { renderFindings } from "../console/pages/findings.js";
import type { InstanceId, RunId } from "../model/index.js";
import { ADMIN_KEY_MFA, ADMIN_KEY_MFA_TITLE } from "../rules/iam/key-posture.js";
import { StateStore } from "../state/s3.js";
import { DAY_MS, type Estate, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";
import { compositionOf } from "./composition.js";

const grant = { Effect: "Allow", Action: "*", Resource: "*" };
const mfa = "aws:MultiFactorAuthPresent";
const ops = ["iam:CreateVirtualMFADevice", "iam:EnableMFADevice"];
const explicitDeny = { ...grant, Effect: "Deny", Action: ops, Condition: { BoolIfExists: { [mfa]: false } } };
const authenticated = { ...grant, Condition: { Bool: { [mfa]: true } } };
const selfScoped = [
  authenticated,
  { ...grant, Action: ops[0], Resource: `arn:aws:iam::${HUB}:mfa/\${aws:username}` },
  { ...grant, Action: ops[1], Resource: `arn:aws:iam::${HUB}:user/svc-api` },
];
const modern = (...Statement: object[]) => ({ Version: "2012-10-17", Statement });
const TIMEOUT = 240_000;

async function check(estate: Estate, n: number) {
  if (n > 1) estate.clock.advance(DAY_MS);
  const scan = await liveRun(estate, n, { again: n > 1 });
  const finding = scan.artifacts.findings.find((f) => f.facts.code === ADMIN_KEY_MFA && f.state !== "RESOLVED");
  if (finding === undefined) throw new Error("No current IAM key posture finding");
  const store = new StateStore({
    s3: estate.bucket.client,
    bucket: "unused",
    instance_id: LIVE_INSTANCE as InstanceId,
  });
  const board = await store.getDashboardRunInput(scan.run_id as RunId);
  if (board === null) throw new Error(`No persisted dashboard for scan ${n} (${scan.state})`);
  const row = board.findings.find((f) => f.fid === finding.finding_id);
  if (row === undefined) throw new Error("No persisted IAM key posture dashboard row");
  const detail = renderFinding({
    board,
    finding: row,
    role: "viewer",
    intent: null,
    runs: [],
    now: new Date(estate.clock.now()),
  }).body;
  expect(detail).toContain('href="/runbooks/R-08"');
  expect(renderFindings(board, new URLSearchParams("view=all")).body).toContain(ADMIN_KEY_MFA_TITLE);
  const cli = renderCliFinding({ run_id: scan.run_id as RunId, latest: true, finding, cited: [], missing: [] });
  return { finding, row, detail, cli, evidence: scan.artifacts.evidence, digest: compositionOf(scan.artifacts).digest };
}

describe("IAM key posture from API response fixtures to the full-scan console", () => {
  it(
    "uses valid unused-slot N/A and holds stale reports, rotations and an old user generation",
    async () => {
      const estate = makeOfflineEstate();
      const policies = [modern(...selfScoped)];
      estate.scenario.iamKeyPosture = { policies };
      const fresh = await check(estate, 1);
      expect(fresh.finding.facts).toMatchObject({
        key_posture: "allowed",
        observed_active_keys: 1,
        mfa_enrolled: false,
      });
      expect(fresh.row.severity).toBe("high");
      const scope = "root-path virtual MFA ARN named exactly after this user";
      expect(fresh.row.observed).toContain(scope);
      expect(JSON.stringify(fresh.digest)).toContain(scope);
      expect(fresh.detail).toContain("Long-term key with the MFA key absent is allowed");
      expect(fresh.cli).toContain("Long-term key with the MFA key absent is allowed");
      expect(fresh.finding.evidence.flatMap((r) => r.fields)).toEqual(
        expect.arrayContaining([
          "material.user_creation_time",
          "material.access_key_1_last_rotated",
          "volatile.GeneratedTime",
        ]),
      );

      estate.scenario.iamKeyPosture = { policies, generatedHoursAgo: 5 };
      const stale = await check(estate, 2);
      expect(stale.finding.facts).toMatchObject({ key_posture: "unknown", posture_gap: "report_freshness" });
      expect(stale.row).toMatchObject({ fid: fresh.row.fid, state: "PERSISTING" });
      expect(stale.detail).toContain("older than four hours");
      expect(stale.cli).toContain("older than four hours");
      expect(stale.finding.facts).not.toHaveProperty("mfa_enrolled");

      estate.scenario.iamKeyPosture = { policies, keyCreated: "2026-01-02T00:00:00Z" };
      const rotated = await check(estate, 3);
      expect(rotated.finding.facts).toMatchObject({
        key_posture: "unknown",
        observed_active_keys: 1,
        posture_gap: "credential_generation",
      });
      expect(rotated.row.fid).toBe(fresh.row.fid);
      expect(rotated.detail).toContain("could not be matched to the same credential inventory");

      estate.scenario.iamKeyPosture = { policies, userCreated: "2025-03-01T00:00:00Z" };
      const recreated = await check(estate, 4);
      expect(recreated.row.fid).not.toBe(fresh.row.fid);
      expect(recreated.finding.facts).toMatchObject({ key_posture: "unknown", posture_gap: "credential_generation" });
    },
    TIMEOUT,
  );

  it(
    "holds incomplete policies and uses the declared policy language version",
    async () => {
      const estate = makeOfflineEstate();
      estate.scenario.iamKeyPosture = { policies: [modern(grant, explicitDeny)], unreadAttachment: true };
      const deny = await check(estate, 1);
      expect(deny.finding.facts).toMatchObject({
        key_posture: "unknown",
        posture_gap: "policy_documents",
        mfa_absent: "unknown",
        mfa_true: "unknown",
      });
      expect(deny.finding.facts).not.toHaveProperty("posture_explicit_deny");
      expect(deny.detail).toContain("MFA explicitly true in the policy comparison is unknown");

      estate.scenario.iamKeyPosture = { policies: [modern(grant, { ...explicitDeny, Condition: { Bool: {} } })] };
      const condition = await check(estate, 2);
      expect(condition.finding.facts).toMatchObject({ key_posture: "unknown", posture_gap: "policy_documents" });

      estate.scenario.iamKeyPosture = { policies: [modern(grant)], groupList: {} };
      const group = await check(estate, 3);
      expect(group.finding.facts).toMatchObject({ key_posture: "unknown", posture_gap: "group_inventory" });
      expect(group.detail).toContain("group membership");

      estate.scenario.iamKeyPosture = { policies: [{ Version: "2008-10-17", Statement: selfScoped }] };
      const legacy = await check(estate, 4);
      expect(legacy.finding.facts).toMatchObject({
        key_posture: "restricted",
        mfa_absent: "restricted",
        mfa_true: "allowed",
      });
      expect(legacy.finding.facts).not.toHaveProperty("posture_explicit_deny");
      expect(legacy.row.severity).toBe("info");

      const groupPolicy = { document: modern(explicitDeny) };
      estate.scenario.iamKeyPosture = { policies: [modern(grant)], groupList: ["readers"], groupPolicy };
      const inherited = await check(estate, 5);
      expect(inherited.finding.facts).toMatchObject({ key_posture: "restricted", posture_explicit_deny: true });
      expect(inherited.finding.evidence.flatMap((r) => r.fields)).toEqual(
        expect.arrayContaining([
          "material.GroupName_h",
          "material.GroupList_h",
          "material.PolicyVersionList[0].VersionId",
        ]),
      );

      estate.scenario.iamKeyPosture = {
        policies: [modern(grant)],
        groupList: ["readers"],
        groupPolicy: { ...groupPolicy, versionMatches: false },
      };
      const superseded = await check(estate, 6);
      expect(superseded.finding.facts).toMatchObject({ key_posture: "unknown", posture_gap: "policy_documents" });
      expect(superseded.finding.facts).not.toHaveProperty("posture_explicit_deny");

      const groupList = [null, "readers"];
      estate.scenario.iamKeyPosture = { policies: [modern(grant)], groupList, groupPolicy };
      const partialDeny = await check(estate, 7);
      expect(partialDeny.finding.facts).toMatchObject({
        key_posture: "unknown",
        posture_gap: "group_inventory",
        mfa_absent: "unknown",
        mfa_true: "unknown",
        mfa_true_gap: "group_inventory",
      });
      expect(partialDeny.finding.facts).not.toHaveProperty("posture_explicit_deny");
      expect(partialDeny.detail).toContain("group membership");

      estate.scenario.iamKeyPosture = { policies: [modern(grant)], groupList };
      const partialAllow = await check(estate, 8);
      expect(partialAllow.finding.facts).toMatchObject({
        key_posture: "unknown",
        mfa_absent: "unknown",
        posture_gap: "group_inventory",
      });
    },
    TIMEOUT,
  );

  it(
    "binds the report and key-list names to the user ARN, including an IAM path",
    async () => {
      const estate = makeOfflineEstate();
      const posture = { policies: [modern(grant)], userPath: "/integrations/watch/" };
      estate.scenario.iamKeyPosture = posture;
      const matching = await check(estate, 1);
      expect(matching.finding.facts).toMatchObject({ key_posture: "allowed", observed_active_keys: 1 });

      estate.scenario.iamKeyPosture = { ...posture, reportUserName: "alice" };
      const mismatchedReport = await check(estate, 2);
      expect(mismatchedReport.row).toMatchObject({ fid: matching.row.fid, state: "CHANGED" });
      expect(mismatchedReport.finding.facts).toMatchObject({
        key_posture: "unknown",
        posture_gap: "credential_identity",
      });
      expect(mismatchedReport.detail).toContain("the returned username and IAM ARN disagree");
      expect(mismatchedReport.finding.facts).not.toHaveProperty("mfa_enrolled");

      estate.scenario.iamKeyPosture = { ...posture, userArnName: "different-user", reportUserName: "different-user" };
      const mismatchedUser = await check(estate, 3);
      expect(mismatchedUser.finding.facts).toMatchObject({
        key_posture: "unknown",
        posture_gap: "credential_identity",
        observed_active_keys: 0,
      });
      const keys = mismatchedUser.evidence.filter((rec) => rec.kind === "iam.access_key");
      expect(keys).toHaveLength(1);
      expect(keys[0]?.material).toMatchObject({ IamJoinAmbiguous: true });
      expect(keys[0]?.material).not.toHaveProperty("UserId_h");

      estate.scenario.iamKeyPosture = { ...posture, keyUserName: "alice" };
      const mismatchedKey = await check(estate, 4);
      expect(mismatchedKey.finding.facts).toMatchObject({ key_posture: "unknown", posture_gap: "key_inventory" });
    },
    TIMEOUT,
  );

  it(
    "rejects incomplete timestamps and malformed inactive slot values from collected pages",
    async () => {
      const estate = makeOfflineEstate();
      const policies = [modern(grant)];
      const variants = [
        { reportKeyDate: "2026-01-01T00:00:00+00:00", reportUnusedSlotDate: "N/A" },
        { reportUnusedSlotDate: "unread-value" },
        { reportKeyDate: "2026-01-01" },
        { reportKeyDate: "2026-01-01T00:00Z" },
        { keyDateInput: "2026-01-01" },
      ];
      for (const [i, variant] of variants.entries()) {
        estate.scenario.iamKeyPosture = { policies, ...variant };
        const result = await check(estate, i + 1);
        if (i === 0) {
          expect(result.finding.facts).toMatchObject({ key_posture: "allowed", mfa_enrolled: false });
        } else {
          expect(["CHANGED", "PERSISTING"]).toContain(result.row.state);
          expect(result.row.severity).toBe("high");
          expect(result.finding.facts).toMatchObject({ key_posture: "unknown", posture_gap: "credential_generation" });
          expect(result.detail).toContain("could not be matched to the same credential inventory");
          expect(result.finding.facts).not.toHaveProperty("mfa_enrolled");
        }
      }
    },
    TIMEOUT,
  );

  it(
    "requires the exact organization root and a consistent policy type read",
    async () => {
      const estate = makeOfflineEstate();
      const policies = [modern(grant)];
      const deny = modern(explicitDeny);
      estate.scenario.iamKeyPosture = { policies, org: { deny } };
      const matching = await check(estate, 1);
      expect(matching.finding.facts).toMatchObject({
        key_posture: "restricted",
        posture_layer: "scp",
        posture_explicit_deny: true,
      });
      expect(matching.finding.evidence.flatMap((ref) => ref.fields)).toContain("material.RootId_h");
      expect(matching.row.severity).toBe("info");
      expect(matching.detail).toContain("explicit deny in SCPs");

      const variants = ["wrong-target", "wrong-root-arn", "conflicting-types", "missing-scp-type"] as const;
      for (const [i, rootCase] of variants.entries()) {
        estate.scenario.iamKeyPosture = { policies, org: { deny, rootCase } };
        const held = await check(estate, i + 2);
        expect(held.row.severity).toBe("high");
        expect(held.row.state).not.toBe("UNOBSERVED");
        expect(held.finding.facts).toMatchObject({ key_posture: "unknown", posture_gap: "scp_inventory" });
        expect(held.finding.facts).not.toHaveProperty("posture_explicit_deny");
        expect(held.detail).toContain("SCP status, documents or attachments were not established");
      }
    },
    TIMEOUT,
  );
});
