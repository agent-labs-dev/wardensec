import { describe, expect, it } from "vitest";
import { type AuthenticEvent, authenticEvent } from "../intake/authentic.js";
import { envelope } from "../intake/testing.js";
import { deriveFollow } from "./derive.js";
import type { FollowMatch } from "./match.js";

// acceptance: what a firing contains, read only from what AWS wrote in the response; a trigger with no act row contains
// the creating source and names the exact resource in a keeper task.

const A = "111122223333";
const MALLORY = `arn:aws:iam::${A}:user/mallory`;
const ID = "0a1b2c3d-4e5f-4a6b-8c7d-000000000001";

function ev(
  eventName: string,
  responseElements: unknown,
  requestParameters: unknown = {},
  region = "us-east-1",
): AuthenticEvent {
  const r = authenticEvent(
    JSON.stringify(
      envelope(
        { region },
        {
          eventID: ID,
          eventName,
          awsRegion: region,
          userIdentity: { type: "IAMUser", arn: MALLORY, accountId: A, accessKeyId: "AKIAAAAAAAAAAAAAAAA1" },
          requestParameters,
          responseElements,
        },
      ),
    ),
    { accounts: new Set([A]) },
  );
  if (!r.ok) throw new Error(r.reason);
  return r.event;
}
const creation = (trigger: string): Extract<FollowMatch, { fires: true }> =>
  ({ fires: true, trigger, kind: "creation", source: "principal" }) as Extract<FollowMatch, { fires: true }>;

describe("follow targets from responseElements", () => {
  it("takes a created user and role by the ARN and id AWS returned", () => {
    const u = deriveFollow(
      ev(
        "CreateUser",
        { user: { arn: `arn:aws:iam::${A}:user/new1`, userId: "AIDAAAAAAAAAAAAAAAAAA", userName: "new1" } },
        { userName: "decoy" },
      ),
      creation("CreateUser"),
    );
    expect(u.targets).toEqual([
      {
        act: "aws.iam.user.quarantine",
        target: {
          cloud: "aws",
          account: A,
          region: "global",
          type: "iam.user",
          arn: `arn:aws:iam::${A}:user/new1`,
          unique_id: "AIDAAAAAAAAAAAAAAAAAA",
        },
      },
    ]);
    expect(u.additions.principal_arns).toEqual([`arn:aws:iam::${A}:user/new1`]);
    const r = deriveFollow(
      ev("CreateRole", { role: { arn: `arn:aws:iam::${A}:role/x/r1`, roleId: "AROAAAAAAAAAAAAAAAAAA" } }),
      creation("CreateRole"),
    );
    expect(r.targets[0]).toMatchObject({
      act: "aws.iam.role.quarantine",
      target: { type: "iam.role", unique_id: "AROAAAAAAAAAAAAAAAAAA" },
    });
    expect(r.additions.issuer_role_arns).toEqual([`arn:aws:iam::${A}:role/x/r1`]);
  });

  it("takes a minted key by the id AWS returned, its owner resolved later from the user name AWS returned", () => {
    const k = deriveFollow(
      ev(
        "CreateAccessKey",
        { accessKey: { accessKeyId: "AKIAAAAAAAAAAAAAAAA9", userName: "new1", status: "Active" } },
        { userName: "other" },
      ),
      creation("CreateAccessKey"),
    );
    expect(k.keys).toEqual([{ account: A, key_id: "AKIAAAAAAAAAAAAAAAA9", user_name: "new1" }]);
    expect(k.additions.access_key_ids).toEqual(["AKIAAAAAAAAAAAAAAAA9"]);
  });

  it("takes every launched instance, in its own region", () => {
    const i = deriveFollow(
      ev(
        "RunInstances",
        { instancesSet: { items: [{ instanceId: "i-0123456789abcdef0" }, { instanceId: "i-0fedcba9876543210" }] } },
        {},
        "eu-west-1",
      ),
      creation("RunInstances"),
    );
    expect(i.targets.map((t) => t.target.arn)).toEqual([
      `arn:aws:ec2:eu-west-1:${A}:instance/i-0123456789abcdef0`,
      `arn:aws:ec2:eu-west-1:${A}:instance/i-0fedcba9876543210`,
    ]);
    expect(i.targets.every((t) => t.act === "aws.ec2.instance.isolate")).toBe(true);
  });

  it("never takes a target from request parameters: a response without its fields yields none and contains the source", () => {
    const d = deriveFollow(
      ev("CreateUser", null, { userName: "victim", arn: `arn:aws:iam::${A}:user/victim` }),
      creation("CreateUser"),
    );
    expect(d.targets).toEqual([]);
    expect(d.contain_source).toBe(true);
    const bad = deriveFollow(
      ev("CreateUser", { user: { arn: "arn:aws:iam::999:user/x", userId: "AIDA" } }),
      creation("CreateUser"),
    );
    expect(bad.targets).toEqual([]);
  });

  it("refuses a returned ARN in another account than the event's", () => {
    const d = deriveFollow(
      ev("CreateRole", { role: { arn: "arn:aws:iam::444455556666:role/r", roleId: "AROAAAAAAAAAAAAAAAAAA" } }),
      creation("CreateRole"),
    );
    expect(d.targets).toEqual([]);
  });
});

describe("a trigger with no act row", () => {
  it("contains the creating source and names the exact resource AWS returned", () => {
    for (const [name, resp, resource] of [
      [
        "CreateOpenIDConnectProvider",
        { openIDConnectProviderArn: `arn:aws:iam::${A}:oidc-provider/token.example.com` },
        `arn:aws:iam::${A}:oidc-provider/token.example.com`,
      ],
      [
        "CreateSAMLProvider",
        { sAMLProviderArn: `arn:aws:iam::${A}:saml-provider/idp` },
        `arn:aws:iam::${A}:saml-provider/idp`,
      ],
      [
        "CreateFunction20150331",
        { functionArn: `arn:aws:lambda:us-east-1:${A}:function:f1` },
        `arn:aws:lambda:us-east-1:${A}:function:f1`,
      ],
      [
        "CreateAccessEntry",
        { accessEntry: { accessEntryArn: `arn:aws:eks:us-east-1:${A}:access-entry/c/role/${A}/r/ab` } },
        `arn:aws:eks:us-east-1:${A}:access-entry/c/role/${A}/r/ab`,
      ],
      [
        "CreateVirtualMFADevice",
        { virtualMFADevice: { serialNumber: `arn:aws:iam::${A}:mfa/dev1` } },
        `arn:aws:iam::${A}:mfa/dev1`,
      ],
    ] as const) {
      const d = deriveFollow(ev(name, resp), creation(name.replace(/2015\d+$/, "")));
      expect(d.targets, name).toEqual([]);
      expect(d.contain_source, name).toBe(true);
      expect(d.tasks, name).toEqual([
        {
          code: "delete_attacker_created",
          resource: { account: A, region: "us-east-1", kind: expect.any(String), id: resource },
        },
      ]);
    }
  });

  it("names a grant's role and a trust change's role, which only the request carries, in its name shape", () => {
    const g = deriveFollow(ev("PutRolePolicy", null, { roleName: "ops", policyName: "p" }), {
      fires: true,
      trigger: "PutRolePolicy",
      kind: "grant_on_other",
      source: "principal",
    });
    expect(g.tasks).toEqual([
      {
        code: "remove_granted_permission",
        resource: { account: A, region: "global", kind: "iam.role_name", id: "ops" },
      },
    ]);
    const t = deriveFollow(
      ev("UpdateAssumeRolePolicy", null, { roleName: "a b<script>" }),
      creation("UpdateAssumeRolePolicy"),
    );
    expect(t.tasks).toEqual([]);
    expect(t.contain_source).toBe(true);
  });

  it("re-fences a fenced principal on a session minted by or into it, with the keeper task for a pod token", () => {
    const into = deriveFollow(
      ev("AssumeRoleWithWebIdentity", {
        assumedRoleUser: { arn: `arn:aws:sts::${A}:assumed-role/ci/pod`, assumedRoleId: "AROAX:pod" },
      }),
      { fires: true, trigger: "AssumeRoleWithWebIdentity", kind: "session_into_fenced", source: "fenced" },
    );
    expect(into.refence).toEqual({ by: "into", account_name: `${A}:ci` });
    expect(into.contain_source).toBe(false);
    expect(into.tasks.map((x) => x.code)).toEqual(["restart_pod_token"]);
    const by = deriveFollow(ev("GetSessionToken", { credentials: {} }), {
      fires: true,
      trigger: "GetSessionToken",
      kind: "session_by_fenced",
      source: "fenced",
    });
    expect(by.refence).toEqual({ by: "caller", account_name: null });
  });

  it("contains the source of an assume out of the estate, naming the role it went into", () => {
    const d = deriveFollow(
      ev("AssumeRole", {
        assumedRoleUser: { arn: "arn:aws:sts::999988887777:assumed-role/exfil/s1", assumedRoleId: "AROAX:s1" },
      }),
      { fires: true, trigger: "AssumeRole", kind: "assume_out_of_estate", source: "principal" },
    );
    expect(d.contain_source).toBe(true);
    expect(d.tasks).toEqual([
      {
        code: "fix_trust_policy",
        resource: { account: "999988887777", region: "global", kind: "iam.role_name", id: "exfil" },
      },
    ]);
  });
});
