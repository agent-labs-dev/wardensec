import { describe, expect, it } from "vitest";
import { property } from "../../testing/rng.js";
import {
  ACCT,
  ADMIN_DOCUMENT,
  attachUserPolicy,
  event,
  INSTALL,
  INVENTORY,
  loginProfile,
  mallory,
  ORG_TRAIL,
  policies,
  putRolePolicy,
  READ_DOCUMENT,
  role,
  STACKSET_EXEC,
  trailCall,
  user,
  WARDEN_DEPLOY,
} from "./__fixtures__/templates.js";
import { grantsEverything } from "./caller-clauses.js";
import { CLAUSE_UNKNOWN, type ClauseContext, runClause } from "./clauses.js";

// The caller clauses' truth tables. A record a
// clause cannot read never holds; a grant or a trail call it cannot judge is unknown, which a person reads.

type Raw = Record<string, unknown>;
const ADMIN_POLICY = `arn:aws:iam::${ACCT}:policy/team-admin`;
const READ_POLICY = `arn:aws:iam::${ACCT}:policy/team-read`;
const CTX: ClauseContext = {
  inventory: INVENTORY,
  policies: policies({ [ADMIN_POLICY]: ADMIN_DOCUMENT, [READ_POLICY]: READ_DOCUMENT }),
  install: INSTALL,
};
const run = (name: string, raw: Raw, ctx: Partial<ClauseContext> = {}): string => {
  const v = runClause(name, raw, { ...CTX, ...ctx });
  return v.holds ? "holds" : v.why;
};
const iam = (eventName: string, requestParameters: Raw, over: Raw = {}) =>
  event({ userIdentity: mallory(), eventName, readOnly: false, requestParameters, ...over });

describe("grant_admin_equivalent", () => {
  const doc = (d: unknown) => ({ roleName: "r", policyName: "p", policyDocument: JSON.stringify(d) });
  const stmt = (s: Raw | readonly Raw[]) => doc({ Version: "2012-10-17", Statement: s });
  it.each([
    ["AdministratorAccess attached", attachUserPolicy(mallory(), "eve", "AdministratorAccess"), "holds"],
    [
      "IAMFullAccess attached",
      iam("AttachRolePolicy", { roleName: "r", policyArn: "arn:aws:iam::aws:policy/IAMFullAccess" }),
      "holds",
    ],
    [
      "AdministratorAccess on a group, in another partition",
      iam("AttachGroupPolicy", { groupName: "g", policyArn: "arn:aws-us-gov:iam::aws:policy/AdministratorAccess" }),
      "holds",
    ],
    ["ReadOnlyAccess attached", attachUserPolicy(mallory(), "eve", "ReadOnlyAccess"), "not_admin"],
    [
      "a customer policy named like admin, whose document the verifier does not hold",
      iam("AttachUserPolicy", { userName: "e", policyArn: `arn:aws:iam::${ACCT}:policy/AdministratorAccess` }),
      "grant_unknown",
    ],
    ["a customer admin policy the index proves", attachUserPolicy(mallory(), "e", ADMIN_POLICY), "holds"],
    ["a customer read policy the index proves", attachUserPolicy(mallory(), "e", READ_POLICY), "not_admin"],
    ["an attach without a policy", iam("AttachUserPolicy", { userName: "e" }), "grant_unknown"],
    ["an inline Allow * on *", putRolePolicy(mallory(), "r", ADMIN_DOCUMENT), "holds"],
    [
      "an inline iam:* on *",
      iam("PutRolePolicy", stmt({ Effect: "Allow", Action: ["s3:*", "IAM:*"], Resource: ["*"] })),
      "holds",
    ],
    ["an inline narrow grant", putRolePolicy(mallory(), "r", READ_DOCUMENT), "not_admin"],
    [
      "Allow * on one bucket",
      iam("PutUserPolicy", stmt({ Effect: "Allow", Action: "*", Resource: "arn:aws:s3:::b" })),
      "not_admin",
    ],
    [
      "Allow * with an always-true condition",
      iam(
        "PutUserPolicy",
        stmt({ Effect: "Allow", Action: "*", Resource: "*", Condition: { Bool: { "aws:SecureTransport": "true" } } }),
      ),
      "grant_unknown",
    ],
    [
      "Allow * with an empty condition",
      iam("PutUserPolicy", stmt({ Effect: "Allow", Action: "*", Resource: "*", Condition: {} })),
      "grant_unknown",
    ],
    ["Deny *", iam("PutGroupPolicy", stmt({ Effect: "Deny", Action: "*", Resource: "*" })), "not_admin"],
    [
      "Allow * beside a Deny",
      iam(
        "PutUserPolicy",
        stmt([
          { Effect: "Allow", Action: "*", Resource: "*" },
          { Effect: "Deny", Action: "iam:*", Resource: "*" },
        ]),
      ),
      "grant_unknown",
    ],
    [
      "NotAction of all of IAM",
      iam("PutGroupPolicy", stmt({ Effect: "Allow", NotAction: "iam:*", Resource: "*" })),
      "not_admin",
    ],
    [
      "NotAction excludes one IAM call",
      iam("PutUserPolicy", stmt({ Effect: "Allow", NotAction: "iam:DeleteAccountAlias", Resource: "*" })),
      "grant_unknown",
    ],
    [
      "NotAction of part of IAM",
      iam("PutUserPolicy", stmt({ Effect: "Allow", NotAction: ["iam:PassRole"], Resource: "*" })),
      "grant_unknown",
    ],
    [
      "iam:* on every IAM resource by ARN wildcard",
      iam("PutRolePolicy", stmt({ Effect: "Allow", Action: "iam:*", Resource: "arn:aws:iam::*:*" })),
      "holds",
    ],
    [
      "iam:* on every role",
      iam("PutRolePolicy", stmt({ Effect: "Allow", Action: "iam:*", Resource: "arn:aws:iam::*:role/*" })),
      "grant_unknown",
    ],
    [
      "part of IAM's writes on *",
      iam("PutRolePolicy", stmt({ Effect: "Allow", Action: ["iam:Put*", "iam:Attach*"], Resource: "*" })),
      "grant_unknown",
    ],
    [
      "a wildcard covering all of IAM",
      iam("PutRolePolicy", stmt({ Effect: "Allow", Action: "i?m:*", Resource: "*" })),
      "holds",
    ],
    [
      "NotResource",
      iam("PutUserPolicy", stmt({ Effect: "Allow", Action: "*", NotResource: "arn:aws:s3:::b" })),
      "grant_unknown",
    ],
    [
      "a document that does not parse",
      iam("PutUserPolicy", { userName: "e", policyDocument: "{not json" }),
      "grant_unknown",
    ],
    [
      "a document with a repeated key",
      iam("PutUserPolicy", { policyDocument: '{"Statement":[],"Statement":[]}' }),
      "grant_unknown",
    ],
    ["a document past the bound", iam("PutUserPolicy", { policyDocument: " ".repeat(70_000) }), "grant_unknown"],
    ["a new default version of *", iam("CreatePolicyVersion", { ...doc(ADMIN_DOCUMENT), setAsDefault: true }), "holds"],
    [
      "a new version of * not made default",
      iam("CreatePolicyVersion", { ...doc(ADMIN_DOCUMENT), setAsDefault: false }),
      "not_admin",
    ],
    ["a group membership", iam("AddUserToGroup", { userName: "e", groupName: "admins" }), "needs_read"],
    ["a default version switch", iam("SetDefaultPolicyVersion", { policyArn: "x", versionId: "v2" }), "needs_read"],
    ["a trust policy change", iam("UpdateAssumeRolePolicy", { roleName: "r", policyDocument: "{}" }), "needs_read"],
    ["another service", iam("AttachUserPolicy", {}, { eventSource: "sts.amazonaws.com" }), "not_applicable"],
  ] as [string, Raw, string][])("%s", (_, raw, want) => expect(run("grant_admin_equivalent", raw)).toBe(want));

  it.each([
    ["iam:* on every IAM resource in the event's own account", "iam:*", `arn:aws:iam::${ACCT}:*`, "holds"],
    ["* on every IAM resource in the event's own account", "*", `arn:aws:iam::${ACCT}:*`, "holds"],
    [
      "iam:* on the role, user and policy of the event's own account",
      "iam:*",
      [`arn:aws:iam::${ACCT}:role/*`, `arn:aws:iam::${ACCT}:user/*`, `arn:aws:iam::${ACCT}:policy/*`],
      "grant_unknown",
    ],
    // biome-ignore lint/suspicious/noTemplateCurlyInString: the text is an IAM policy variable under test.
    ["iam:* on a resource named by a policy variable", "iam:*", "arn:aws:iam::*:user/${aws:username}", "grant_unknown"],
    ["iam:* on every IAM resource in another partition", "iam:*", "arn:aws-us-gov:iam::*:*", "grant_unknown"],
  ] as [string, string, string | readonly string[], string][])(
    "account-scoped grant: %s",
    (_, action, resource, want) =>
      expect(
        run(
          "grant_admin_equivalent",
          iam("PutRolePolicy", stmt({ Effect: "Allow", Action: action, Resource: resource })),
        ),
      ).toBe(want),
  );

  it("calls an account-scoped grant unknown, never not admin, when no event scope is known", () => {
    const text = JSON.stringify({
      Statement: { Effect: "Allow", Action: "iam:*", Resource: "arn:aws:iam::111122223333:*" },
    });
    expect(grantsEverything(text)).toBeNull();
  });

  it("calls wildcard patterns before or in the service segment unknown, never false", () => {
    const scope = { account: ACCT, partition: "aws" };
    for (const resource of [
      "arn:a*:r*/Admin*",
      "arn:a*:s3:::bucket/*",
      "arn:a?s:s3:::bucket/*",
      "a*n:aws:s3:::bucket/*",
      "arn:aws:i*x:a:b:c",
      "arn:aws:s3*",
    ]) {
      const text = JSON.stringify({
        Statement: { Effect: "Allow", Action: "iam:*", Resource: resource },
      });
      expect(grantsEverything(text, scope), resource).toBeNull();
      expect(
        run(
          "grant_admin_equivalent",
          iam("PutRolePolicy", stmt({ Effect: "Allow", Action: "iam:*", Resource: resource })),
        ),
        resource,
      ).toBe("grant_unknown");
    }
    expect(
      grantsEverything(
        JSON.stringify({ Statement: { Effect: "Allow", Action: "iam:*", Resource: "arn:aws:s3:::bucket/*" } }),
        scope,
      ),
    ).toBe(false);
  });

  it("never holds on a failed call", () => {
    const failed = { ...attachUserPolicy(mallory(), "e", "AdministratorAccess"), errorCode: "AccessDenied" };
    expect(run("grant_admin_equivalent", failed)).toBe("not_applicable");
  });

  it("calls a customer policy unknown when the verifier holds no documents, or its lookup fails", () => {
    expect(run("grant_admin_equivalent", attachUserPolicy(mallory(), "e", ADMIN_POLICY), { policies: null })).toBe(
      "grant_unknown",
    );
    const broken = {
      document: () => {
        throw new Error("read");
      },
    };
    expect(run("grant_admin_equivalent", attachUserPolicy(mallory(), "e", ADMIN_POLICY), { policies: broken })).toBe(
      "grant_unknown",
    );
  });

  it("never answers 'not admin' for a grant it cannot judge: every such why is unknown", () => {
    for (const w of ["grant_unknown", "needs_read"] as const) expect(CLAUSE_UNKNOWN.has(w)).toBe(true);
    expect(CLAUSE_UNKNOWN.has("not_admin")).toBe(false);
  });

  it("does not infer a universal grant from matching sample resource names", () => {
    expect(
      grantsEverything(
        JSON.stringify({ Statement: { Effect: "Allow", Action: "*", Resource: "arn:aws:iam::*:*/wd-probe" } }),
      ),
    ).toBeNull();
  });

  it("reads a policy document totally (fuzz)", () => {
    const parts = ['{"Statement":', "[", "]", "{", "}", '"Effect":"Allow"', '"Action":"*"', '"Resource":"*"', ",", ":"];
    property({ seed: 0x6a17, runs: 2000 }, (rand) => {
      const text = Array.from({ length: rand.int(0, 12) }, () => rand.pick(parts)).join("");
      expect([true, false, null]).toContain(grantsEverything(text));
    });
    // Wildcards are matched in linear time: a pattern of many stars never stalls.
    const stars = JSON.stringify({ Statement: [{ Effect: "Allow", Action: `${"*a".repeat(200)}b`, Resource: "*" }] });
    expect(grantsEverything(stars)).toBe(false);
  });
});

describe("door_on_another_user", () => {
  it.each([
    ["a password set on another user", loginProfile(mallory(), "UpdateLoginProfile", "bob"), "holds"],
    ["a password made for another user", loginProfile(mallory(), "CreateLoginProfile", "bob"), "holds"],
    ["an MFA device on another user", iam("EnableMFADevice", { userName: "bob", serialNumber: "arn:x" }), "holds"],
    ["a role resetting a user", loginProfile(role("helpdesk-role"), "UpdateLoginProfile", "bob"), "holds"],
    ["a person changing their own password", loginProfile(mallory(), "UpdateLoginProfile"), "own_user"],
    ["a person naming themselves", loginProfile(mallory(), "UpdateLoginProfile", "mallory"), "own_user"],
    ["a role with no user named", loginProfile(role("r"), "UpdateLoginProfile"), "unreadable"],
    [
      "a same-named caller from another account",
      loginProfile(user("bob", "AKIAEXAMPLE000000002", "444455556666"), "UpdateLoginProfile", "bob"),
      "unreadable",
    ],
    ["a virtual MFA device alone", iam("CreateVirtualMFADevice", { virtualMFADeviceName: "x" }), "not_applicable"],
  ] as [string, Raw, string][])("%s", (_, raw, want) => expect(run("door_on_another_user", raw)).toBe(want));
});

describe("trail_tamper", () => {
  const stack = (caller: Raw) => ({ ...caller, invokedBy: "cloudformation.amazonaws.com" });
  it.each([
    [
      "the organisation trail stopped",
      trailCall(mallory(), "cloudtrail", "StopLogging", { name: "org-trail" }),
      "holds",
    ],
    [
      "the organisation trail deleted by ARN",
      trailCall(mallory(), "cloudtrail", "DeleteTrail", { name: ORG_TRAIL }),
      "holds",
    ],
    [
      "the organisation trail changed",
      trailCall(mallory(), "cloudtrail", "UpdateTrail", { name: "org-trail" }),
      "holds",
    ],
    [
      "the organisation trail's selectors changed",
      trailCall(mallory(), "cloudtrail", "PutEventSelectors", { trailName: ORG_TRAIL }),
      "holds",
    ],
    [
      "a team's own data-events trail changed",
      trailCall(mallory(), "cloudtrail", "PutEventSelectors", { trailName: "team-data-events" }),
      "not_warden_trail",
    ],
    [
      "a team's own trail stopped to save cost",
      trailCall(mallory(), "cloudtrail", "StopLogging", { name: "team-data-events" }),
      "not_warden_trail",
    ],
    [
      "a same-named trail in another region",
      { ...trailCall(mallory(), "cloudtrail", "StopLogging", { name: "org-trail" }), awsRegion: "eu-west-1" },
      "not_warden_trail",
    ],
    ["StartLogging", trailCall(mallory(), "cloudtrail", "StartLogging", { name: "org-trail" }), "not_applicable"],
    ["a trail call naming no trail", trailCall(mallory(), "cloudtrail", "StopLogging", {}), "unreadable"],
    ["Warden's forwarder deleted", trailCall(mallory(), "events", "DeleteRule", { name: "wardensec-trail" }), "holds"],
    [
      "Warden's ECR forwarder disabled",
      trailCall(mallory(), "events", "DisableRule", { name: "wardensec-trail-ecr" }),
      "holds",
    ],
    [
      "Warden's forwarder stripped",
      trailCall(mallory(), "events", "RemoveTargets", { rule: "wardensec-trail-integrity", ids: ["1"] }),
      "holds",
    ],
    [
      "Warden's forwarder disabled by PutRule",
      trailCall(mallory(), "events", "PutRule", { name: "wardensec-trail", state: "DISABLED" }),
      "holds",
    ],
    [
      "Warden's forwarder given a pattern that matches nothing",
      trailCall(mallory(), "events", "PutRule", { name: "wardensec-trail", eventPattern: '{"source":["none"]}' }),
      "holds",
    ],
    [
      "Warden's forwarder pointed at another bus",
      trailCall(mallory(), "events", "PutTargets", { rule: "wardensec-trail", targets: [{ id: "x", arn: "arn:x" }] }),
      "holds",
    ],
    [
      "Warden's order rule deleted",
      trailCall(mallory(), "events", "DeleteRule", { name: "wardensec-defend-orders" }),
      "holds",
    ],
    [
      "on the default bus by name",
      trailCall(mallory(), "events", "DeleteRule", { name: "wardensec-trail", eventBusName: "default" }),
      "holds",
    ],
    [
      "on the default bus by ARN",
      trailCall(mallory(), "events", "DeleteRule", {
        name: "wardensec-trail",
        eventBusName: `arn:aws:events:us-east-1:${ACCT}:event-bus/default`,
      }),
      "holds",
    ],
    [
      "Warden's order rule on the hub's own trail bus, by name",
      trailCall(mallory(), "events", "DisableRule", {
        name: "wardensec-defend-orders-in",
        eventBusName: "wardensec-trail",
      }),
      "holds",
    ],
    [
      "Warden's intake rule on the hub's own trail bus, by ARN",
      trailCall(mallory(), "events", "RemoveTargets", {
        rule: "wardensec-defend-intake-in",
        eventBusName: `arn:aws:events:us-east-1:${ACCT}:event-bus/wardensec-trail`,
        ids: ["1"],
      }),
      "holds",
    ],
    [
      "a Warden-named rule on a team's own bus",
      trailCall(mallory(), "events", "PutTargets", { rule: "wardensec-trail", eventBusName: "team-wardensec-trail" }),
      "not_warden_rule",
    ],
    [
      "a same-named rule on another bus",
      trailCall(mallory(), "events", "DeleteRule", { name: "wardensec-trail", eventBusName: "team" }),
      "not_warden_rule",
    ],
    ["a team's own rule", trailCall(mallory(), "events", "DeleteRule", { name: "team-alerts" }), "not_warden_rule"],
    ["a team's own rule put", trailCall(mallory(), "events", "PutRule", { name: "team-alerts" }), "not_warden_rule"],
    [
      "a look-alike prefix",
      trailCall(mallory(), "events", "DeleteRule", { name: "xwardensec-trail" }),
      "not_warden_rule",
    ],
    ["a rule call with no name", trailCall(mallory(), "events", "DisableRule", {}), "unreadable"],
    ["EnableRule", trailCall(mallory(), "events", "EnableRule", { name: "wardensec-trail" }), "not_applicable"],
    [
      "Warden's own deploy role updating its rule",
      trailCall(role("Wardensec-Deploy"), "events", "PutRule", { name: "wardensec-trail" }),
      "warden_role",
    ],
    [
      "Warden's stack set removing its rules on uninstall",
      trailCall(stack(role("stacksets-exec-0123456789abcdef")), "events", "DeleteRule", {
        name: "wardensec-trail-ecr",
      }),
      "warden_role",
    ],
    [
      "an operator's own stack delete through CloudFormation",
      trailCall(stack(role("platform-admin")), "events", "DeleteRule", { name: "wardensec-trail-recon" }),
      "via_stack",
    ],
    [
      "a stack changing the organisation trail",
      trailCall(stack(role("platform-admin")), "cloudtrail", "UpdateTrail", { name: "org-trail" }),
      "via_stack",
    ],
  ] as [string, Raw, string][])("%s", (_, raw, want) => expect(run("trail_tamper", raw)).toBe(want));

  it("holds a Warden-named rule the verified install does not name, instead of dropping it", () => {
    const unlisted = trailCall(mallory(), "events", "DeleteRule", { name: "wardensec-trail-stackset-admin" });
    expect(run("trail_tamper", unlisted)).toBe("install_unknown");
    expect(CLAUSE_UNKNOWN.has("install_unknown")).toBe(true);
  });

  it("never treats the shared stack-set execution role as Warden's own", () => {
    const shared = `arn:aws:iam::${ACCT}:role/AWSCloudFormationStackSetExecutionRole`;
    const install = { ...INSTALL, roles: [...INSTALL.roles, shared] };
    const direct = trailCall(role("AWSCloudFormationStackSetExecutionRole"), "events", "DeleteRule", {
      name: "wardensec-trail",
    });
    expect(run("trail_tamper", direct, { install })).toBe("holds");
    const throughStack = trailCall(stack(role("AWSCloudFormationStackSetExecutionRole")), "events", "DeleteRule", {
      name: "wardensec-trail",
    });
    expect(run("trail_tamper", throughStack, { install })).toBe("via_stack");
  });

  it("is unknown when the install's trails and roles cannot be read", () => {
    const stop = trailCall(mallory(), "cloudtrail", "StopLogging", { name: "org-trail" });
    expect(run("trail_tamper", stop, { install: null })).toBe("install_unknown");
    const rule = trailCall(role("Wardensec-Deploy"), "events", "DeleteRule", { name: "wardensec-trail" });
    expect(run("trail_tamper", rule, { install: null })).toBe("install_unknown");
    expect(run("trail_tamper", rule, { install: { ...INSTALL, roles: [STACKSET_EXEC] } })).toBe("holds");
    expect(INSTALL.roles).toContain(WARDEN_DEPLOY);
    for (const w of ["via_stack", "install_unknown"] as const) expect(CLAUSE_UNKNOWN.has(w)).toBe(true);
  });
});
