import { describe, expect, it } from "vitest";
import type { RawPage } from "../collectors/aws/types.js";
import type { EvidenceSource } from "../model/index.js";
import { eventsOf, isEventsPage, ScopeJoin } from "./pages.js";

const ACCOUNT = "123456789012";
const SHA = "a".repeat(64);
const AT = "2026-09-08T06:00:00.000Z";

function page(api: string, body: RawPage["body"], region: EvidenceSource["region"] = "global"): RawPage {
  const collector = api.startsWith("iam:")
    ? "iam"
    : api === "cloudtrail:LookupEvents"
      ? "cloudtrail-events"
      : "cloudtrail-posture";
  return {
    collector,
    source: { api, account: ACCOUNT, region, page: 1, response_sha256: SHA, request: {} },
    observed_at: AT,
    items: 1,
    body,
  };
}

describe("ScopeJoin: iam", () => {
  it("joins users with their MFA devices, keys with last-use and owner, policies with listed versions; roles, groups and rows leave at once", () => {
    const join = new ScopeJoin("iam");
    const immediate = join.absorb(
      page("iam:GetAccountAuthorizationDetails", {
        UserDetailList: [
          { UserName: "u1", UserId: "AIDAEXAMPLE0000000001", Arn: `arn:aws:iam::${ACCOUNT}:user/team/u1` },
        ],
        RoleDetailList: [{ RoleName: "r1", RoleId: "AROAEXAMPLE0000000001" }],
        GroupDetailList: [{ GroupName: "g1", GroupId: "AGPAEXAMPLE0000000001" }],
        Policies: [
          { Arn: `arn:aws:iam::${ACCOUNT}:policy/p1`, PolicyId: "ANPAEXAMPLE0000000001", PolicyVersionList: [] },
        ],
      }),
    );
    expect(immediate).toEqual([
      expect.objectContaining({ kind: "iam.role", raw: { RoleName: "r1", RoleId: "AROAEXAMPLE0000000001" } }),
      expect.objectContaining({ kind: "iam.group", raw: { GroupName: "g1", GroupId: "AGPAEXAMPLE0000000001" } }),
    ]);
    expect(
      join.absorb(page("iam:GetCredentialReport", { Rows: [{ user: "<root_account>" }, { user: "u1" }] })),
    ).toEqual([expect.objectContaining({ kind: "iam.credential_report", raw: { user: "u1", is_root: false } })]);
    expect(
      join.absorb(
        page("iam:ListAccessKeys", {
          AccessKeyMetadata: [{ UserName: "u1", AccessKeyId: "AKIAEXAMPLE000000001", Status: "Active" }],
        }),
      ),
    ).toEqual([]);
    join.absorb(
      page("iam:GetAccessKeyLastUsed", {
        AccessKeyId: "AKIAEXAMPLE000000001",
        AccessKeyLastUsed: { ServiceName: "s3" },
      }),
    );
    join.absorb(
      page("iam:ListVirtualMFADevices", {
        VirtualMFADevices: [{ SerialNumber: "arn:x", EnableDate: AT, User: { UserName: "u1" } }],
      }),
    );
    join.absorb(
      page("iam:ListPolicyVersions", {
        PolicyArn: `arn:aws:iam::${ACCOUNT}:policy/p1`,
        Versions: [{ VersionId: "v1" }],
      }),
    );
    join.absorb(page("iam:GetAccountSummary", { SummaryMap: { Users: 1, AccountPasswordPresent: 0 } }));
    expect(join.absorb(page("iam:GetAccountPasswordPolicy", { PasswordPolicy: null, Exists: false }))).toEqual([
      expect.objectContaining({ kind: "iam.password_policy", raw: { Exists: false } }),
    ]);
    const [root, ...joined] = join.finish();
    expect(root).toMatchObject({
      kind: "iam.credential_report",
      raw: { user: "<root_account>", is_root: true, password_enabled: false },
    });
    expect(joined.map((i) => i.kind)).toEqual(["iam.user", "iam.access_key", "iam.policy"]);
    expect(joined[0]?.raw).toEqual({
      UserName: "u1",
      UserId: "AIDAEXAMPLE0000000001",
      Arn: `arn:aws:iam::${ACCOUNT}:user/team/u1`,
      MFADevices: [{ SerialNumber: "arn:x", EnableDate: AT }],
    });
    expect(joined[1]?.raw).toEqual({
      UserName: "u1",
      AccessKeyId: "AKIAEXAMPLE000000001",
      Status: "Active",
      AccessKeyLastUsed: { ServiceName: "s3" },
      UserId: "AIDAEXAMPLE0000000001",
    });
    expect(joined[2]?.raw).toMatchObject({ PolicyVersionList: [{ VersionId: "v1" }] });
    expect(join.unmapped).toEqual({});
    // A second finish is empty: the joined items left exactly once.
    expect(join.finish()).toEqual([]);
  });

  it("uses live root key and MFA state instead of a cached credential report", () => {
    const join = new ScopeJoin("iam");
    join.absorb(
      page("iam:GetCredentialReport", {
        Rows: [
          {
            user: "<root_account>",
            arn: `arn:aws:iam::${ACCOUNT}:root`,
            access_key_1_active: "false",
            mfa_active: "true",
          },
        ],
      }),
    );
    join.absorb(
      page("iam:GetAccountSummary", {
        SummaryMap: {
          AccountPasswordPresent: 0,
          AccountAccessKeysPresent: 1,
          AccountMFAEnabled: 0,
        },
      }),
    );
    expect(join.finish()).toMatchObject([
      {
        kind: "iam.credential_report",
        source: { api: "iam:GetAccountSummary" },
        raw: { root_access_keys_present: true, mfa_active: false },
      },
    ]);
  });

  it("produces root evidence when IAM returned a summary but no report", () => {
    const join = new ScopeJoin("iam");
    join.absorb(
      page("iam:GetAccountSummary", {
        SummaryMap: {
          AccountPasswordPresent: 1,
          AccountAccessKeysPresent: 0,
          AccountMFAEnabled: 0,
        },
      }),
    );
    expect(join.finish()).toMatchObject([
      {
        kind: "iam.credential_report",
        raw: { is_root: true, password_enabled: true, mfa_active: false },
      },
    ]);
  });

  it("does not treat cached MFA as current when the summary did not answer", () => {
    const join = new ScopeJoin("iam");
    const row = { user: "<root_account>", mfa_active: "true" };
    expect(join.absorb(page("iam:GetCredentialReport", { Rows: [row] }))).toEqual([]);
    expect(join.finish()).toMatchObject([{ kind: "iam.credential_report", raw: { is_root: true } }]);
  });

  it("instance profiles leave on their page with the role list as a set; a key whose last-use read never arrived carries none", () => {
    const join = new ScopeJoin("iam");
    const profile = (roles: RawPage["body"][]) => ({
      InstanceProfileName: "p1",
      InstanceProfileId: "AIPAEXAMPLE0000000001",
      Arn: `arn:aws:iam::${ACCOUNT}:instance-profile/p1`,
      Roles: roles,
    });
    const roleA = { RoleName: "a", RoleId: "AROAEXAMPLE0000000001", Arn: `arn:aws:iam::${ACCOUNT}:role/a` };
    const roleB = { RoleName: "b", RoleId: "AROAEXAMPLE0000000002", Arn: `arn:aws:iam::${ACCOUNT}:role/b` };
    const empty = { InstanceProfileName: "p2", InstanceProfileId: "AIPAEXAMPLE0000000002", Arn: "arn:x" };
    const items = join.absorb(
      page("iam:ListInstanceProfiles", { InstanceProfiles: [profile([roleB, roleA]), empty], IsTruncated: false }),
    );
    expect(items.map((i) => i.kind)).toEqual(["iam.instance_profile", "iam.instance_profile"]);
    const swapped = new ScopeJoin("iam").absorb(
      page("iam:ListInstanceProfiles", { InstanceProfiles: [profile([roleA, roleB])] }),
    );
    expect(swapped[0]?.raw).toEqual(items[0]?.raw);
    expect(items[1]?.raw).toEqual({ ...empty, Roles: [] });

    join.absorb(
      page("iam:GetAccountAuthorizationDetails", {
        UserDetailList: [
          { UserName: "u1", UserId: "AIDAEXAMPLE0000000001", Arn: `arn:aws:iam::${ACCOUNT}:user/team/u1` },
        ],
      }),
    );
    join.absorb(
      page("iam:ListAccessKeys", {
        AccessKeyMetadata: [
          { UserName: "u1", AccessKeyId: "AKIAEXAMPLE000000001", Status: "Active" },
          { UserName: "u1", AccessKeyId: "AKIAEXAMPLE000000002", Status: "Inactive" },
        ],
      }),
    );
    // Only the second key's read came back (a never-used key answers N/A with no date).
    join.absorb(
      page("iam:GetAccessKeyLastUsed", {
        AccessKeyId: "AKIAEXAMPLE000000002",
        AccessKeyLastUsed: { ServiceName: "N/A", Region: "N/A" },
      }),
    );
    const keys = join.finish().filter((i) => i.kind === "iam.access_key");
    expect(keys.map((k) => [k.raw.AccessKeyId, Object.hasOwn(k.raw, "AccessKeyLastUsed")])).toEqual([
      ["AKIAEXAMPLE000000001", false],
      ["AKIAEXAMPLE000000002", true],
    ]);
  });
});

describe("ScopeJoin: cloudtrail-posture", () => {
  it("merges status and selectors onto the trail by TrailARN", () => {
    const join = new ScopeJoin("cloudtrail-posture");
    const arn = `arn:aws:cloudtrail:us-east-1:${ACCOUNT}:trail/t`;
    expect(
      join.absorb(page("cloudtrail:DescribeTrails", { trailList: [{ TrailARN: arn, Name: "t" }] }, "us-east-1")),
    ).toEqual([]);
    join.absorb(page("cloudtrail:GetTrailStatus", { TrailARN: arn, IsLogging: true }, "us-east-1"));
    join.absorb(
      page("cloudtrail:GetEventSelectors", { TrailARN: arn, AdvancedEventSelectors: [{ Name: "m" }] }, "us-east-1"),
    );
    expect(join.finish()).toEqual([
      expect.objectContaining({
        kind: "cloudtrail.trail",
        raw: { TrailARN: arn, Name: "t", Status: { IsLogging: true }, AdvancedEventSelectors: [{ Name: "m" }] },
      }),
    ]);
  });
});

describe("events pages", () => {
  it("returns the parsed CloudTrail records and nothing for a page without them", () => {
    const p = page(
      "cloudtrail:LookupEvents",
      {
        Events: [
          { EventId: "x", CloudTrailEvent: { eventName: "CreateUser" } },
          { EventId: "y", CloudTrailEvent: null },
        ],
      },
      "us-east-1",
    );
    expect(isEventsPage(p)).toBe(true);
    expect(eventsOf(p)).toEqual([{ eventName: "CreateUser" }]);
    expect(eventsOf(page("cloudtrail:LookupEvents", null, "us-east-1"))).toEqual([]);
  });
});

describe("ScopeJoin: the week-2 arms", () => {
  const raw = (collector: RawPage["collector"], api: string, body: RawPage["body"]): RawPage => ({
    collector,
    source: { api, account: ACCOUNT, region: "us-east-1", page: 1, response_sha256: SHA, request: {} },
    observed_at: AT,
    items: 1,
    body,
  });

  it("dispatches by the cell's collector: kms aliases, orgs accounts and rds export tasks leave on their page", () => {
    const kms = new ScopeJoin("kms");
    expect(
      kms
        .absorb(
          raw("kms", "kms:ListAliases", {
            Aliases: [{ AliasName: "alias/example", TargetKeyId: "1234abcd-12ab-34cd-56ef-1234567890ab" }],
          }),
        )
        .map((i) => i.kind),
    ).toEqual(["kms.alias"]);
    const orgs = new ScopeJoin("orgs");
    expect(
      orgs
        .absorb(raw("orgs", "organizations:ListAccounts", { Accounts: [{ Id: ACCOUNT, State: "ACTIVE" }] }))
        .map((i) => [i.kind, i.raw.Status]),
    ).toEqual([["orgs.account", "ACTIVE"]]);
    const rds = new ScopeJoin("rds");
    expect(
      rds
        .absorb(raw("rds", "rds:DescribeExportTasks", { ExportTasks: [{ ExportTaskIdentifier: "export-1" }] }))
        .map((i) => i.kind),
    ).toEqual(["rds.export_task"]);
  });

  it("counts an arm's unmapped pages and reports the arm's unjoined resources", () => {
    const kms = new ScopeJoin("kms");
    expect(kms.absorb(raw("kms", "kms:GetPublicKey", { KeyId: "k" }))).toEqual([]);
    expect(kms.unmapped).toEqual({ "kms:GetPublicKey": 1 });
    expect(kms.finish()).toEqual([]);
    const ec2 = new ScopeJoin("ec2");
    ec2.absorb(raw("ec2", "ec2:DescribeSnapshots", { Snapshots: [{ SnapshotId: "snap-0123456789abcdef0" }] }));
    // No attribute page arrived: the snapshot leaves no item and is counted, never emitted as "not shared".
    expect(ec2.finish()).toEqual([]);
    expect(ec2.unjoined).toEqual({ "ec2.snapshot": 1 });
    expect(new ScopeJoin("iam").unjoined).toEqual({});
  });
});
