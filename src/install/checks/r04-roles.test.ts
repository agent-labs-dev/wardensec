import { describe, expect, it } from "vitest";
import {
  ACCOUNT,
  awsError,
  type EstateOptions,
  estate,
  githubTrust,
  identityCenterTrust,
  MFA_TRUST,
  type Routes,
  shapeIssues,
} from "../__fixtures__/estate.js";
import { parsePolicyDocument } from "../aws.js";
import { humanTrustGuard, r04Roles } from "./r04-roles.js";

async function r4(opts: EstateOptions = {}) {
  const e = estate(opts);
  const result = await r04Roles(e.deps).run(e.ctx);
  expect(shapeIssues(result)).toEqual([]);
  return { e, result };
}

const DEFAULT_TRUSTS: Record<string, string> = {
  "wardensec-iac-deploy": MFA_TRUST,
  "wardensec-analyst": MFA_TRUST,
  "wardensec-operator": MFA_TRUST,
  "wardensec-policy-check": githubTrust("repo:example-org/warden:ref:refs/heads/main"),
};

function roles(overrides: Record<string, string | null>): Routes {
  const trusts = { ...DEFAULT_TRUSTS, ...overrides };
  return {
    "iam:GetRole": (input) => {
      const name = String(input.RoleName);
      const document = trusts[name];
      if (document === undefined || document === null) throw awsError("iam", "GetRole", "NoSuchEntityException", 404);
      return {
        Role: { RoleName: name, Arn: `arn:aws:iam::${ACCOUNT}:role/${name}`, AssumeRolePolicyDocument: document },
      };
    },
  };
}

function baseRoutes(base: { parameters: Record<string, string> }): Routes {
  return {
    "cloudformation:DescribeStacks": (input) => {
      if (input.StackName !== "wardensec-base") throw awsError("cloudformation", "DescribeStacks", "ValidationError");
      return {
        Stacks: [
          {
            StackId: `arn:aws:cloudformation:eu-central-1:${ACCOUNT}:stack/wardensec-base/0`,
            StackName: "wardensec-base",
            StackStatus: "CREATE_COMPLETE",
            CreationTime: new Date(0),
            Parameters: Object.entries(base.parameters).map(([ParameterKey, ParameterValue]) => ({
              ParameterKey,
              ParameterValue,
            })),
          },
        ],
      };
    },
  };
}

const INSTALL_STEP_6 = "https://wardensec.ai/docs/install-checks#step-6--the-operator-roles";

describe("R4 Operator roles", () => {
  it("is done when the four roles exist, the human ones admit MFA or this account's Identity Center and CI trusts one branch", async () => {
    const { result } = await r4();
    expect(result.status).toBe("done");
    expect(result.evidence).toEqual([
      { label: "wardensec-iac-deploy", value: "MFA required" },
      { label: "wardensec-analyst", value: "MFA required" },
      { label: "wardensec-operator", value: "MFA required" },
      { label: "wardensec-policy-check", value: "Trusts repo:example-org/warden:ref:refs/heads/main only" },
    ]);
  });

  it("accepts human roles that admit only this account's Identity Center, whole or by permission set", async () => {
    const sso = `arn:aws:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com`;
    const { result } = await r4({
      routes: roles({
        "wardensec-iac-deploy": identityCenterTrust(),
        "wardensec-analyst": identityCenterTrust([
          `${sso}/AWSReservedSSO_Admins_????????????????`,
          `${sso}/*/AWSReservedSSO_Admins_????????????????`,
        ]),
      }),
    });
    expect(result.status).toBe("done");
    expect(result.evidence.slice(0, 3)).toEqual([
      { label: "wardensec-iac-deploy", value: "This account's Identity Center only" },
      { label: "wardensec-analyst", value: "This account's Identity Center only" },
      { label: "wardensec-operator", value: "MFA required" },
    ]);
  });

  it("refuses a human role that admits another account's Identity Center, a wider path or any principal", async () => {
    const wrong = [
      identityCenterTrust("arn:aws:iam::999999999999:role/aws-reserved/sso.amazonaws.com/*"),
      identityCenterTrust(`arn:aws:iam::${ACCOUNT}:role/aws-reserved/*`),
      identityCenterTrust(`arn:aws:iam::${ACCOUNT}:role/*`),
      identityCenterTrust(`arn:aws:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/*`, "*"),
      identityCenterTrust(
        `arn:aws:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/*`,
        "arn:aws:iam::999999999999:root",
      ),
    ];
    for (const trust of wrong) {
      const { result } = await r4({ routes: roles({ "wardensec-operator": trust }) });
      expect(result.status).toBe("problem");
      expect(result.summary).toContain("wardensec-operator can be assumed by more than your people");
    }
  });

  it("takes GitHub's immutable subject, which is the stronger form and which some organizations enforce", async () => {
    // repo:<owner>@<orgId>/<repo>@<repoId>:ref:refs/heads/main pins the numeric ids, so renaming or recreating
    // either side does not silently move the trust. Refusing it told such an estate its hardened trust was a branch
    // pattern a write collaborator could assume — the opposite of true, and unfixable, because the plain form is
    // what their organisation refuses to issue.
    const immutable = await r4({
      routes: roles({
        "wardensec-policy-check": githubTrust("repo:example-org@12345678/warden@123456789:ref:refs/heads/main"),
      }),
    });
    expect(immutable.result.status).toBe("done");

    // What the check is actually for still fails, in the same shape.
    const loose = await r4({
      routes: roles({
        "wardensec-policy-check": githubTrust("repo:example-org@12345678/warden@123456789:*", "StringLike"),
      }),
    });
    expect(loose.result.status).toBe("problem");
    expect(loose.result.summary).toContain("could assume it");
  });

  it("refuses a CI role that trusts every branch, linking the INSTALL section", async () => {
    const { result } = await r4({
      routes: roles({ "wardensec-policy-check": githubTrust("repo:example-org/warden:*", "StringLike") }),
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "wardensec-policy-check trusts repo:example-org/warden:* . A write collaborator who pushes a branch could assume it. Update its trust to repo:example-org/warden:ref:refs/heads/main (INSTALL Step 6).",
    );
    expect(result.fix).toEqual({
      text: "Create or fix the roles as INSTALL Step 6 shows, then reload.",
      link: INSTALL_STEP_6,
    });
  });

  it("refuses a human role that is neither MFA-only nor limited to this account's Identity Center", async () => {
    const ifExists = MFA_TRUST.replace(encodeURIComponent('"Bool"'), encodeURIComponent('"BoolIfExists"'));
    const { result } = await r4({ routes: roles({ "wardensec-analyst": ifExists }) });
    expect(result.summary).toBe(
      "wardensec-analyst can be assumed by more than your people: its trust policy has no aws:MultiFactorAuthPresent condition and does not limit aws:PrincipalArn to this account's Identity Center roles.",
    );
  });

  it("refuses a missing role, and needs the operator when none exist, still linking the step", async () => {
    const one = await r4({ routes: roles({ "wardensec-operator": null }) });
    expect(one.result.status).toBe("problem");
    expect(one.result.summary).toBe("wardensec-operator does not exist.");
    expect(one.result.fix?.link).toBe(INSTALL_STEP_6);
    const gone = {
      "wardensec-iac-deploy": null,
      "wardensec-analyst": null,
      "wardensec-operator": null,
      "wardensec-policy-check": null,
    };
    const none = await r4({ routes: roles(gone) });
    expect(none.result.status).toBe("needs_you");
    expect(none.result.summary).toBe("None of the operator roles exist yet.");
    // The repository comes from the edge stack, so the row that runs before INSTALL Step 6 still links Step 6.
    expect(none.result.fix).toEqual({
      text: "Create or fix the roles as INSTALL Step 6 shows, then reload.",
      link: INSTALL_STEP_6,
    });
    // Without a RepositoryUrl and without the CI role there is nothing to link, and the row says the step by name.
    const blind = await r4({ routes: roles(gone), edge: { parameters: { RepositoryUrl: "" } } });
    expect(blind.result.fix).toEqual({ text: "Create or fix the roles as INSTALL Step 6 shows, then reload." });
  });

  it("is done with the three human roles when the base made them and no CI role was asked for", async () => {
    const base = { stackName: "wardensec-base", parameters: { OperatorRoles: "create", PolicyCheckSubjects: "" } };
    const ci = { "wardensec-policy-check": null };
    const e = estate({ routes: { ...roles(ci), ...baseRoutes(base) } });
    const result = await r04Roles(e.deps).run(e.ctx);
    expect(result.status).toBe("done");
    expect(result.summary).toBe(
      "The three human roles exist and admit only MFA or this account's Identity Center; no CI role was asked for.",
    );
    const asked = estate({
      routes: {
        ...roles(ci),
        ...baseRoutes({
          ...base,
          parameters: { OperatorRoles: "create", PolicyCheckSubjects: "repo:o/r:ref:refs/heads/main" },
        }),
      },
    });
    expect((await r04Roles(asked.deps).run(asked.ctx)).summary).toBe("wardensec-policy-check does not exist.");
  });

  it("reads the role names the hub stack names, and refuses the Wardensec- prefix", async () => {
    const renamed = await r4({
      hub: { parameters: { AnalystRoleName: "Wardensec-Analyst" } },
      routes: roles({ "Wardensec-Analyst": MFA_TRUST }),
    });
    expect(renamed.e.aws.calls.map((c) => c.input.RoleName)).toContain("Wardensec-Analyst");
    expect(renamed.result.summary).toBe(
      "Wardensec-Analyst starts with Wardensec-, which the organization policy reserves for Warden's own roles.",
    );
  });

  it("checks the hub's analyst role and reports its trust under the configured name", async () => {
    const hub = { parameters: { AnalystRoleName: "security-analyst" } };
    const supplied = await r4({ hub, routes: roles({ "security-analyst": MFA_TRUST, "wardensec-analyst": null }) });
    expect(supplied.result.status).toBe("done");
    expect(supplied.result.evidence).toEqual([
      { label: "wardensec-iac-deploy", value: "MFA required" },
      { label: "security-analyst", value: "MFA required" },
      { label: "wardensec-operator", value: "MFA required" },
      { label: "wardensec-policy-check", value: "Trusts repo:example-org/warden:ref:refs/heads/main only" },
    ]);
    const asked = supplied.e.aws.calls.filter((c) => c.action === "GetRole").map((c) => c.input.RoleName);
    expect(asked).toContain("security-analyst");
    expect(asked).not.toContain("wardensec-analyst");
    const local = identityCenterTrust(`arn:aws:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/*`);
    const federated = await r4({ hub, routes: roles({ "security-analyst": local }) });
    expect(federated.result.status).toBe("done");
    expect(federated.result.evidence).toContainEqual({
      label: "security-analyst",
      value: "This account's Identity Center only",
    });
    const loose = identityCenterTrust("arn:aws:iam::999999999999:role/aws-reserved/sso.amazonaws.com/*");
    const unguarded = await r4({ hub, routes: roles({ "security-analyst": loose }) });
    expect(unguarded.result.status).toBe("problem");
    expect(unguarded.result.summary).toContain("security-analyst can be assumed by more than your people");
    const absent = await r4({ hub, routes: roles({}) });
    expect(absent.result.status).toBe("problem");
    expect(absent.result.summary).toBe("security-analyst does not exist.");
  });

  it("holds every statement that allows AssumeRole to MFA or to this account's Identity Center", () => {
    const arn = `arn:aws:iam::${ACCOUNT}:role/wardensec-analyst`;
    const guard = (trust: string) => humanTrustGuard(parsePolicyDocument(trust, "url") ?? [], arn);
    expect(guard(MFA_TRUST)).toBe("mfa");
    expect(guard(identityCenterTrust())).toBe("identity-center");
    expect(humanTrustGuard([], arn)).toBeNull();
    const open = encodeURIComponent(JSON.stringify({ Statement: [{ Effect: "Allow", Action: "sts:*" }] }));
    expect(guard(open)).toBeNull();
    const both = JSON.stringify({
      Statement: [
        ...(JSON.parse(decodeURIComponent(MFA_TRUST)) as { Statement: unknown[] }).Statement,
        { Effect: "Allow", Principal: { AWS: "*" }, Action: "sts:AssumeRole" },
      ],
    });
    expect(guard(encodeURIComponent(both))).toBeNull();
  });
});

it("skips the optional CI role in existing-role mode", async () => {
  const names: string[] = [];
  const humanRoles = roles({ "wardensec-policy-check": null })["iam:GetRole"];
  const { result } = await r4({
    routes: {
      ...baseRoutes({ parameters: { OperatorRoles: "existing", PolicyCheckSubjects: "" } }),
      "iam:GetRole": (input, options) => {
        names.push(String(input.RoleName));
        return humanRoles?.(input, options);
      },
    },
  });
  expect(result.status).toBe("done");
  expect(result.summary).toContain("no CI role was asked for");
  expect(names).not.toContain("wardensec-policy-check");
});

it("distinguishes disabled human trust from broad trust", async () => {
  const disabled = encodeURIComponent(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Deny", Principal: "*", Action: "sts:AssumeRole" }],
    }),
  );
  const { result } = await r4({ routes: roles({ "wardensec-operator": disabled }) });
  expect(result.status).toBe("needs_you");
  expect(result.summary).toContain("wardensec-operator allows no one to assume it.");
});
