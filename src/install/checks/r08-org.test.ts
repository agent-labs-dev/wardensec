import { describe, expect, it } from "vitest";
import { guardCopy } from "../../../tools/policy-docs.js";
import { ORG_GUARD_POLICIES } from "../../setup/org/count.js";
import {
  ACCOUNT,
  awsError,
  type EstateOptions,
  estate,
  GUARD_HUB_CONTENT,
  GUARD_MEMBER_CONTENT,
  INSTALL_GUARD_CONTENT,
  MANAGEMENT_ACCOUNT,
  RCP_CONTENT,
  SCP_CONTENT,
  shapeIssues,
  TARGET_OU,
} from "../__fixtures__/estate.js";
import { parsePolicyDocument } from "../aws.js";
import { AwsCallError } from "../aws-call.js";
import { runCheck } from "./index.js";
import { GUARD_TARGET_POLICIES, RELEASE_PROJECTIONS, r08Org, statementProjection } from "./r08-org.js";

async function r8(opts: EstateOptions = {}) {
  const e = estate(opts);
  const result = await r08Org(e.deps).run(e.ctx);
  expect(shapeIssues(result)).toEqual([]);
  return { e, result };
}

// The hub account's guard copy, replaced: every other target reads as the fixture renders it.
const policy = (guard: string) => ({
  "organizations:DescribePolicy": (input: Readonly<Record<string, unknown>>) => ({
    Policy: {
      Content:
        input.PolicyId === "p-guardhub001"
          ? guard
          : input.PolicyId === "p-guardmem001"
            ? GUARD_MEMBER_CONTENT
            : input.PolicyId === "p-install0001"
              ? INSTALL_GUARD_CONTENT
              : RCP_CONTENT,
    },
  }),
});

// This suite's subject changed (CARRY "ORG MODE BLOCKER"): wardensec-org attaches per target, not at the root. The hub
// account carries Wardensec-Guard-Hub, Wardensec-Install-Guard and Wardensec-NoData; each target OU
// Wardensec-Guard-Member and Wardensec-NoData. Each is held to its own release projection.
describe("R8 Organization policies", () => {
  it("holds the release's statement hashes to infra/org and the two guard copies", () => {
    const projection = (text: string) => statementProjection(parsePolicyDocument(text, "plain") ?? []);
    expect(projection(JSON.stringify(guardCopy("hub")))).toBe(RELEASE_PROJECTIONS["Wardensec-Guard-Hub"]);
    expect(projection(JSON.stringify(guardCopy("member")))).toBe(RELEASE_PROJECTIONS["Wardensec-Guard-Member"]);
    expect(projection(INSTALL_GUARD_CONTENT)).toBe(RELEASE_PROJECTIONS["Wardensec-Install-Guard"]);
    expect(projection(RCP_CONTENT)).toBe(RELEASE_PROJECTIONS["Wardensec-NoData"]);
    // The fixture's copies read as the release's.
    expect(projection(GUARD_HUB_CONTENT)).toBe(RELEASE_PROJECTIONS["Wardensec-Guard-Hub"]);
    expect(projection(GUARD_MEMBER_CONTENT)).toBe(RELEASE_PROJECTIONS["Wardensec-Guard-Member"]);
    expect(GUARD_TARGET_POLICIES.account.map((p) => p.name)).toEqual([...ORG_GUARD_POLICIES.hub, "Wardensec-NoData"]);
    expect(GUARD_TARGET_POLICIES.ou.map((p) => p.name)).toEqual([...ORG_GUARD_POLICIES.ou, "Wardensec-NoData"]);
  });

  it("is done when every target carries its guards and they match, whatever values the environment rendered into them", async () => {
    const rendered = GUARD_HUB_CONTENT.replaceAll("<IAC_DEPLOY_ROLE>", "wardensec-iac-deploy").replaceAll("<P>", "aws");
    const { e, result } = await r8({ routes: policy(JSON.stringify(JSON.parse(rendered))) });
    expect(result.status).toBe("done");
    expect(result.evidence.at(-1)).toEqual({
      label: "Attached per target",
      value: `${ACCOUNT}: Wardensec-Guard-Hub, Wardensec-Install-Guard, Wardensec-NoData; ${TARGET_OU}: Wardensec-Guard-Member, Wardensec-NoData`,
    });
    const targets = e.aws.calls.filter((c) => c.action === "ListPoliciesForTarget").map((c) => c.input.TargetId);
    expect([...new Set(targets)]).toEqual([ACCOUNT, TARGET_OU]);
  });

  // Organizations refuses any member account its list calls, whatever the account's roles hold, until the
  // organization's resource policy names the reader, rather than wording that as a role missing a grant.
  describe("on a member account", () => {
    const refusal = (kind: { deniedBy?: AwsCallError["deniedBy"]; noAllowIn: AwsCallError["noAllowIn"] }) =>
      new AwsCallError("organizations", "ListRoots", "AccessDenied", 400, undefined, kind.deniedBy ?? null, {
        action: "organizations:ListRoots",
        noAllowIn: kind.noAllowIn,
      });
    const refused = (kind: Parameters<typeof refusal>[0]) => ({
      "organizations:ListRoots": () => {
        throw refusal(kind);
      },
    });

    it("waits on the administrator in the management account when the service refuses the read", async () => {
      const { e, result } = await r8({ routes: refused({ noAllowIn: "resource-based policy" }) });
      expect(result.status).toBe("waiting");
      expect(result.summary).toBe(
        `A15 waits on the organization's administrator in the management account (${MANAGEMENT_ACCOUNT}). This account (${ACCOUNT}) is a member: Organizations refuses a member account the guards' own reads, and the organization's resource policy names only the hub's read-only role, so this session cannot read them.`,
      );
      expect(result.evidence[0]?.label).toBe("Organization");
      expect(`${result.summary} ${result.fix?.text}`).not.toMatch(/may not call|Allow /);
      // It read what it could, and asked for no more once the roots were refused.
      expect(e.aws.calls.map((c) => c.action)).toEqual(["DescribeOrganization", "ListRoots"]);
    });

    it("reads the guards as before when the organization lets this session read them", async () => {
      const { result } = await r8({});
      expect(result.status).toBe("done");
    });

    it("still words a missing identity grant, or an explicit deny, as the session's own", async () => {
      for (const kind of [
        { noAllowIn: "identity-based policy" as const },
        { deniedBy: "service control policy" as const, noAllowIn: null },
      ]) {
        const e = estate({ routes: refused(kind) });
        const result = await runCheck(r08Org(e.deps), e.ctx, e.deps);
        expect(result.status).toBe("problem");
        expect(result.summary).not.toContain("A15 waits");
      }
    });

    it("keeps the management account's own refusal a problem: that account is never refused for being a member", async () => {
      const e = estate({
        routes: {
          ...refused({ noAllowIn: "resource-based policy" }),
          "organizations:DescribeOrganization": () => ({ Organization: { Id: "o-example", MasterAccountId: ACCOUNT } }),
        },
      });
      const result = await runCheck(r08Org(e.deps), e.ctx, e.deps);
      expect(result.status).toBe("problem");
    });
  });

  it("checks the hub's targets and waits, never done, when no target OU is named to it", async () => {
    const { result } = await r8({ targetOus: null });
    expect(result.status).toBe("waiting");
    expect(result.summary).toContain("Wardensec-Guard-Member on them was not read");
  });

  it("names a target missing its guard, and the member copy where only the hub copy is", async () => {
    const { result } = await r8({
      routes: {
        "organizations:ListPoliciesForTarget": (input) =>
          input.Filter === "SERVICE_CONTROL_POLICY"
            ? { Policies: input.TargetId === ACCOUNT ? [{ Id: "p-guardhub001", Name: "Wardensec-Guard-Hub" }] : [] }
            : { Policies: [{ Id: "p-nodata0001", Name: "Wardensec-NoData" }] },
      },
    });
    expect(result.status).toBe("needs_you");
    expect(result.summary).toBe(`Wardensec-Install-Guard is not attached to ${ACCOUNT}.`);
    const ou = await r8({
      routes: {
        "organizations:ListPoliciesForTarget": (input) =>
          input.Filter === "SERVICE_CONTROL_POLICY"
            ? {
                Policies:
                  input.TargetId === ACCOUNT
                    ? [
                        { Id: "p-guardhub001", Name: "Wardensec-Guard-Hub" },
                        { Id: "p-install0001", Name: "Wardensec-Install-Guard" },
                      ]
                    : [{ Id: "p-guardhub001", Name: "Wardensec-Guard-Hub" }],
              }
            : { Policies: [{ Id: "p-nodata0001", Name: "Wardensec-NoData" }] },
      },
    });
    expect(ou.result.summary).toBe(`Wardensec-Guard-Member is not attached to ${TARGET_OU}.`);
  });

  it("names both hashes when a guard was edited outside the rendered documents", async () => {
    const edited = JSON.parse(SCP_CONTENT) as { Statement: unknown[] };
    edited.Statement.push({ Sid: "Extra", Effect: "Allow", Action: "*", Resource: "*" });
    const { result } = await r8({ routes: policy(JSON.stringify(edited)) });
    expect(result.status).toBe("problem");
    // The release's own projection, not a copy of its first four characters: the guard is edited from time to time,
    // and a literal here turns every legitimate change of the document into a second, unrelated red test.
    const release = RELEASE_PROJECTIONS["Wardensec-Guard-Hub"].slice(0, 4);
    expect(result.summary).toMatch(
      new RegExp(
        `^Wardensec-Guard-Hub on ${ACCOUNT} differs from this release \\(hash [0-9a-f]{4}\\.\\.\\. vs ${release}\\.\\.\\.\\)\\. It is an earlier release's document, or someone edited it outside the rendered ones; either way the guards this release relies on are not the ones attached\\.$`,
      ),
    );
    expect(result.fix?.link).toBe(
      "https://wardensec.ai/docs/install-checks#step-12--the-organization-scp-rcp-and-delegation",
    );
  });

  // The upgrade case, which is the one that matters for a boundary policy that predates the guard: a hub still
  // carrying the previous document, whose ProtectRoles does not deny iam:CreateRole on Wardensec-*. A look-alike
  // created before that root was ever guarded is still there and can still be named as a new role's boundary, and
  // nothing in the account reports it. The install refuses to call such an estate installed — a red row with Step 12
  // behind it, not a note on a page nobody opens.
  it("is a problem while the hub still carries a guard without the Wardensec-* CreateRole deny", async () => {
    const previous = JSON.parse(SCP_CONTENT) as { Statement: { Sid?: string; Action?: string[] }[] };
    const protect = previous.Statement.find((s) => s.Sid === "ProtectRoles") as { Action: string[] };
    expect(protect.Action).toContain("iam:CreateRole");
    protect.Action = protect.Action.filter((a) => a !== "iam:CreateRole");
    const { result } = await r8({ routes: policy(JSON.stringify(previous)) });
    expect(result.status).toBe("problem");
    expect(result.summary).toContain("differs from this release");
    expect(result.fix?.link).toBe(
      "https://wardensec.ai/docs/install-checks#step-12--the-organization-scp-rcp-and-delegation",
    );
  });

  it("is not needed in an account outside any organization", async () => {
    const { result } = await r8({
      routes: {
        "organizations:DescribeOrganization": () => {
          throw awsError("organizations", "DescribeOrganization", "AWSOrganizationsNotInUseException");
        },
      },
    });
    expect(result.status).toBe("not_needed");
    // a single account is a complete install, and the row says what is left in its place.
    expect(result.summary).toBe(
      "This account is in no organization, so there are no organization policies to attach and no service control policy can bind it. That is a complete install: the hub's endpoint policies are pinned to this account instead, and this rule is skipped.",
    );
    expect(result.fix?.text).toBe(
      "Nothing to do. If this account joins an organization later, run The hub again so its endpoints are pinned to the organization, then attach the guards.",
    );
  });

  it("needs the policy types enabled, then both guards attached", async () => {
    const types = await r8({
      routes: {
        "organizations:ListRoots": () => ({
          Roots: [{ Id: "r-ab12", PolicyTypes: [{ Type: "SERVICE_CONTROL_POLICY", Status: "ENABLED" }] }],
        }),
      },
    });
    expect(types.result.status).toBe("needs_you");
    expect(types.result.summary).toBe("The organization root does not have resource control policies enabled.");
    expect(types.result.fix?.link).toContain(
      "#step-3--choose-the-hub-account-and-enable-the-organization-policy-types",
    );
    const detached = await r8({
      routes: {
        "organizations:ListPoliciesForTarget": (input) =>
          input.Filter === "SERVICE_CONTROL_POLICY"
            ? {
                Policies: [
                  { Id: "p-guardhub001", Name: "Wardensec-Guard-Hub" },
                  { Id: "p-install0001", Name: "Wardensec-Install-Guard" },
                ],
              }
            : { Policies: [] },
      },
    });
    expect(detached.result.summary).toBe(`Wardensec-NoData is not attached to ${ACCOUNT}.`);
  });

  it("notes a hub that is the management account, where service control policies do not apply", async () => {
    const { result } = await r8({
      routes: {
        "organizations:DescribeOrganization": () => ({
          Organization: { Id: "o-exampleorg1", MasterAccountId: ACCOUNT },
        }),
      },
    });
    expect(result.status).toBe("done");
    expect(result.evidence.map((x) => x.label)).toContain("Management account");
    // Posture, in the amendment's words: allowed, and said plainly.
    expect(result.evidence.find((x) => x.label === "Management account")?.value).toBe(
      "This account manages your organization. No service control policy can ever bind it; the boundary and the watchers are what protect it",
    );
  });

  it("renders AccessDenied in the management account as a problem naming the action", async () => {
    const e = estate({
      routes: {
        "organizations:DescribeOrganization": () => ({ Organization: { Id: "o-example", MasterAccountId: ACCOUNT } }),
        "organizations:ListRoots": () => {
          throw awsError("organizations", "ListRoots", "AccessDeniedException");
        },
      },
    });
    const result = await runCheck(r08Org(e.deps), e.ctx, e.deps);
    expect(result.summary).toBe(
      "Could not check the organization policies: this page's role may not call organizations:ListRoots (AccessDeniedException).",
    );
  });
});
