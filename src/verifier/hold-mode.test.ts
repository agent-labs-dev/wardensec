import { describe, expect, it } from "vitest";
import type { HoldMode } from "../authority/kernel/genesiscarry.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { defendScopeOf } from "../selfcheck/defend.js";
import { buildProtectedSet, judgeProtection } from "./judge/protect.js";
import { allows, deployAssumers, names, neverFought, type RoleView } from "./judge/protected.js";
import type { DefendTarget } from "./parse.js";
import { guardVerdict, holdFor, planHoldLine, REASSERTION_LINE } from "./reassert.js";
import { DELIVERY_MS } from "./trail-confirm.js";

// The hold field per account; the guard walk only in `organisation` mode; the root user and every role that may use the
// deploy role are never contained and never fought.

const A = "222222222222";
const B = "333333333333";
const ROOT_ID = "r-ab12";
const HOLDS: HoldMode[] = [
  { account_id: A, mode: "organisation", policy_ids: { hold: "p-hold1234", hub: "p-hub12345", sts: "p-sts12345" } },
  { account_id: B, mode: "account" },
];
const ORG = HOLDS[0] as HoldMode;
const ACCT = HOLDS[1] as HoldMode;

describe("the hold field per account", () => {
  it("names one mode per account in scope; an account outside it has none", () => {
    expect(holdFor(HOLDS, A)?.mode).toBe("organisation");
    expect(holdFor(HOLDS, B)?.mode).toBe("account");
    expect(holdFor(HOLDS, "444444444444")).toBeNull();
  });

  it("carries the re-assertion line on every plan in `account` mode, and none in `organisation` mode", () => {
    expect(planHoldLine(ACCT)).toBe(REASSERTION_LINE);
    expect(REASSERTION_LINE).toMatch(/^Held by re-assertion, .*puts it back\. .*pages for a person to restore; .*\.$/);
    expect(planHoldLine(ORG)).toBeNull();
    // An undo stands until its undoer is named or the delivery bound passes; the line says that bound.
    expect(REASSERTION_LINE).toContain(`at most ${DELIVERY_MS / 60_000}`);
  });

  it("feeds the self-check's scope, with each organization account's own signed guard ids", () => {
    expect(defendScopeOf(HOLDS)).toEqual([
      { account: A, hold: "organisation", policy_ids: { hold: "p-hold1234", sts: "p-sts12345" } },
      { account: B, hold: "account" },
    ]);
  });
});

describe("the guard walk only in `organisation` mode", () => {
  const path = (ids: string[]) => [
    { target_id: A, policy_ids: [] },
    { target_id: "ou-ab12-cdefgh12", policy_ids: ids },
    { target_id: ROOT_ID, policy_ids: ["p-FullAWSAccess"] },
  ];

  it("never walks an account in `account` mode, whatever was read", () => {
    expect(guardVerdict(ACCT, null)).toBe("not_walked");
    expect(guardVerdict(ACCT, [])).toBe("not_walked");
  });

  it("passes in `organisation` mode only with both signed policies on a full path", () => {
    expect(guardVerdict(ORG, path(["p-hold1234", "p-sts12345"]))).toBe("pass");
    expect(guardVerdict(ORG, path(["p-hold1234"]))).toBe("guard_absent");
    expect(guardVerdict(ORG, path(["p-sts12345"]))).toBe("guard_absent");
  });

  it("an unread, empty or incomplete path is guard_absent, never a pass", () => {
    expect(guardVerdict(ORG, null)).toBe("guard_absent");
    expect(guardVerdict(ORG, [])).toBe("guard_absent");
    expect(guardVerdict(ORG, path(["p-hold1234", "p-sts12345"]).slice(0, 2))).toBe("guard_absent");
    expect(guardVerdict(ORG, path(["p-hold1234", "p-sts12345"]).slice(1))).toBe("guard_absent");
  });
});

describe("who may use the deploy role (protected by unique id)", () => {
  const DEPLOY = `arn:aws:iam::${A}:role/Wardensec-Deploy`;
  const CFN_TRUST = {
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Principal: { Service: "cloudformation.amazonaws.com" }, Action: "sts:AssumeRole" }],
  };
  const allow = (Action: unknown, Resource: unknown = "*") => ({
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action, Resource }],
  });
  const role = (name: string, id: string, policies: unknown[]): RoleView => ({
    arn: `arn:aws:iam::${A}:role/${name}`,
    unique_id: id,
    policies: policies as RoleView["policies"],
  });
  const ADMIN = role("Admin", "AROAADMINADMINADMIN01", [allow("*")]);
  const PASSER = role("Deployer", "AROADEPLOYERDEPLOY01", [allow(["iam:passrole"], DEPLOY)]);
  const ASSUMER = role("Assumer", "AROAASSUMERASSUMER01", [allow("sts:AssumeRole", DEPLOY)]);
  const WILD_ASSUMER = role("WildAssumer", "AROAWILDASSUMERWLD01", [
    allow("sts:AssumeRole", "arn:aws:iam::*:role/Wardensec-*"),
  ]);
  const IAM_FULL = role("IamFull", "AROAIAMFULLIAMFULL01", [allow("iam:*", DEPLOY)]);
  const NOT_ACTION = role("NotAction", "AROANOTACTIONNOTAC01", [
    { Version: "2012-10-17", Statement: [{ Effect: "Allow", NotAction: "s3:*", Resource: DEPLOY }] },
  ]);
  const READER = role("Reader", "AROAREADERREADERRD01", [allow(["s3:GetObject", "iam:Get*"])]);
  const OTHER = role("Other", "AROAOTHEROTHEROTHER1", [allow("iam:PassRole", `arn:aws:iam::${A}:role/app-*`)]);

  // A wildcard Action or Resource confers no protection: if it did, every
  // administrator role (one a thief creates included) would be uncontainable. Only a statement naming the deploy role counts.
  it("is every role whose policy names the deploy role for iam:PassRole, and no other", () => {
    expect(
      deployAssumers({ arn: DEPLOY, trust: CFN_TRUST }, [ADMIN, PASSER, ASSUMER, READER, OTHER, IAM_FULL, NOT_ACTION]),
    ).toEqual([PASSER.unique_id]);
  });

  it("never protects an administrator role through a wildcard action or resource", () => {
    const trust = {
      Statement: [{ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:root` }, Action: "sts:AssumeRole" }],
    };
    const thief = role("Thief", "AROATHIEFTHIEFTHIEF1", [allow("*"), allow(["iam:*", "sts:*"]), allow("iam:PassRole")]);
    expect(deployAssumers({ arn: DEPLOY, trust }, [ADMIN, thief, WILD_ASSUMER, IAM_FULL])).toEqual([]);
    expect(names(allow("*") as Json, "iam:PassRole", DEPLOY)).toBe(false);
    expect(names(allow("iam:PassRole") as Json, "iam:PassRole", DEPLOY)).toBe(false);
    expect(names(allow("iam:passrole", DEPLOY) as Json, "iam:PassRole", DEPLOY)).toBe(true);
  });

  it("adds roles allowed to assume it when its trust admits their account, and roles its trust names", () => {
    const trust = (aws: string) => ({
      Statement: [{ Effect: "Allow", Principal: { AWS: aws }, Action: "sts:AssumeRole" }],
    });
    expect(deployAssumers({ arn: DEPLOY, trust: trust(`arn:aws:iam::${A}:root`) }, [ASSUMER, READER])).toEqual([
      ASSUMER.unique_id,
    ]);
    expect(deployAssumers({ arn: DEPLOY, trust: trust(READER.arn) }, [READER])).toEqual([READER.unique_id]);
    expect(deployAssumers({ arn: DEPLOY, trust: trust(`arn:aws:iam::${B}:root`) }, [ASSUMER])).toEqual([]);
  });

  it("reads IAM's URL-encoded documents and NotAction, and over-approximates (conditions and Deny not subtracted)", () => {
    const encoded = encodeURIComponent(JSON.stringify(allow("iam:PassRole", DEPLOY)));
    expect(allows(encoded, "iam:PassRole", DEPLOY)).toBe(true);
    expect(allows({ Statement: [{ Effect: "Allow", NotAction: "s3:*", Resource: "*" }] }, "iam:PassRole", DEPLOY)).toBe(
      true,
    );
    expect(
      allows({ Statement: [{ Effect: "Allow", NotAction: "iam:*", Resource: "*" }] }, "iam:PassRole", DEPLOY),
    ).toBe(false);
    expect(allows({ Statement: [{ Effect: "Deny", Action: "*", Resource: "*" }] }, "iam:PassRole", DEPLOY)).toBe(false);
    expect(allows("not json", "iam:PassRole", DEPLOY)).toBe(false);
  });

  it("refuses to contain them, and the root user, by id", () => {
    const set = buildProtectedSet({
      wardensec: [],
      deploy: [],
      installer: [],
      customer: [],
      breakglass: [],
      deploy_assumers: deployAssumers({ arn: DEPLOY, trust: CFN_TRUST }, [PASSER, ADMIN, READER]),
      instances: [],
      buckets: [],
      k8s_uids: [],
    });
    const target = (r: RoleView) =>
      ({ cloud: "aws", type: "iam.role", arn: r.arn, unique_id: r.unique_id }) as unknown as DefendTarget;
    expect(judgeProtection(target(PASSER), set, {})).toBe("protected_target");
    expect(judgeProtection(target(ADMIN), set, {})).toBeNull();
    expect(judgeProtection(target(READER), set, {})).toBeNull();
    const root = {
      cloud: "aws",
      type: "iam.user",
      arn: `arn:aws:iam::${A}:root`,
      unique_id: A,
    } as unknown as DefendTarget;
    expect(judgeProtection(root, set, {})).toBe("protected_target");
  });
});

describe("never fought", () => {
  const n = {
    act_roles: ["AROAACT"],
    deploy: ["AROADEPLOY"],
    deploy_assumers: ["AROAADMIN"],
    breakglass: ["AIDABREAK"],
  };
  it("spares the root user and each never-fought id, by unique id only", () => {
    expect(neverFought({ arn: `arn:aws:iam::${A}:root`, unique_id: A }, n)).toBe(true);
    for (const id of ["AROAACT", "AROADEPLOY", "AROAADMIN", "AIDABREAK"]) {
      expect(neverFought({ arn: `arn:aws:iam::${A}:role/x`, unique_id: id }, n)).toBe(true);
    }
    // A role named like ours with another id is fought.
    expect(neverFought({ arn: `arn:aws:iam::${A}:role/Wardensec-Deploy`, unique_id: "AROASQUAT" }, n)).toBe(false);
  });
});
