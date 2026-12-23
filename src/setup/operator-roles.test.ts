import { describe, expect, it } from "vitest";
import { AwsCallError } from "../install/aws-call.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { Answers } from "./answers.js";
import {
  iamUserPeopleRoleDisclosure,
  iamUserPeopleRoleProblem,
  OPERATOR_ROLE_NAMES,
  POLICY_CHECK_ROLE,
  readApprovedPeopleTrust,
  resolveOperatorRoles,
} from "./operator-roles.js";

// whether wardensec-base makes the operator roles or keeps the account's own, read from IAM by name.

const ANSWERS = Answers.parse({
  v: 2,
  region: "eu-central-1",
  zone: "wardensec.example.com",
  cluster: "demo-cluster",
  whereDnsLives: "elsewhere",
  firstOperatorEmail: "you@example.com",
  stateRetentionDays: "30",
  watchScope: "this-account",
});
const THREE = ["wardensec-analyst", "wardensec-iac-deploy", "wardensec-operator"];
const FOUR = [...THREE, "wardensec-policy-check"];
const BASE = [...THREE, "wardensec-auditor"];
const ALL = [...BASE, "wardensec-policy-check"];

/** A fake base stack and IAM that can return a role under a different path or stored spelling. */
function account(
  held: readonly string[],
  base?: { status: string; operatorRoles?: string } | AwsCallError,
  paths: Record<string, string> = {},
  principal: unknown = { AWS: "arn:aws:iam::111122223333:role/People" },
  denies: readonly Record<string, unknown>[] = [],
  stored: Record<string, string> = {},
) {
  return recordingAws({
    "iam:GetRole": (input) => {
      const name = String(input.RoleName);
      if (held.includes(name)) {
        const roleName = stored[name] ?? name;
        return {
          Role: {
            RoleName: roleName,
            Arn: `arn:aws:iam::111122223333:role${paths[name] ?? "/"}${roleName}`,
            AssumeRolePolicyDocument: encodeURIComponent(
              JSON.stringify({
                Statement: [
                  { Effect: "Allow", Action: ["sts:AssumeRole", "sts:AssumeRoleWithSAML"], Principal: principal },
                  ...denies,
                ],
              }),
            ),
          },
        };
      }
      throw new AwsCallError("iam", "GetRole", "NoSuchEntity", 404);
    },
    "cloudformation:DescribeStacks": () => {
      if (base instanceof AwsCallError) throw base;
      if (base === undefined) throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400);
      return {
        Stacks: [
          {
            StackStatus: base.status,
            Parameters:
              base.operatorRoles === undefined
                ? []
                : [{ ParameterKey: "OperatorRoles", ParameterValue: base.operatorRoles }],
          },
        ],
      };
    },
  });
}
const withAnswers = (o: Record<string, unknown>) => Answers.parse({ ...ANSWERS, ...o });

describe("the operator roles A02 plans", () => {
  it("reads only the required roles when all four exist and no policy check is requested", async () => {
    const aws = account(FOUR);
    const r = await resolveOperatorRoles(aws, ANSWERS);
    expect(r).toMatchObject({ ok: true, roles: "existing", source: "iam" });
    if (!r.ok) throw new Error("not ok");
    expect(r.plan).toBe(
      "read from IAM: the roles wardensec-analyst, wardensec-iac-deploy, wardensec-operator exist in this account, so this step keeps them",
    );
    // Reads only, one GetRole per name.
    expect(aws.calls.filter((c) => c.action === "GetRole").map((c) => c.input.RoleName)).toEqual(THREE);
    expect(aws.calls.every((c) => /^(Get|Describe)/.test(c.action))).toBe(true);
  });

  it("are kept when the four the base makes exist and no policy-check role is asked for", async () => {
    const r = await resolveOperatorRoles(account(BASE), ANSWERS);
    expect(r).toMatchObject({ ok: true, roles: "existing", source: "iam" });
  });

  it("are made, as today, when none exist; a stray policy-check role alone changes nothing", async () => {
    expect(await resolveOperatorRoles(account([]), ANSWERS)).toMatchObject({ ok: true, roles: "create", plan: null });
    expect(await resolveOperatorRoles(account(["wardensec-policy-check"]), ANSWERS)).toMatchObject({
      ok: true,
      roles: "create",
    });
  });

  it("are refused, with both sets and both remedies, when some exist and some do not", async () => {
    const r = await resolveOperatorRoles(account(["wardensec-iac-deploy", "wardensec-operator"]), ANSWERS);
    expect(r.ok).toBe(false);
    if (r.ok) throw new Error("ok");
    expect(r.unread).toContain("holds wardensec-iac-deploy, wardensec-operator but not wardensec-analyst");
    expect(r.unread).toContain("delete wardensec-iac-deploy, wardensec-operator");
    expect(r.unread).toContain("create wardensec-analyst");
  });

  it("count the policy-check role among those made when a repository is named", async () => {
    const answers = withAnswers({ policyCheckRepository: "acme/infra" });
    const r = await resolveOperatorRoles(account(BASE), answers);
    expect(r.ok).toBe(false);
    if (r.ok) throw new Error("ok");
    expect(r.unread).toContain("but not wardensec-policy-check");
    // All five exist, but the repository answer reaches only roles the base makes: said, not dropped.
    const all = await resolveOperatorRoles(account(ALL), answers);
    expect(all.ok).toBe(false);
    if (all.ok) throw new Error("ok");
    expect(all.unread).toContain("policyCheckRepository applies only to roles wardensec-base makes");
  });

  it("follow an answer of existing without reading anything", async () => {
    const aws = account(BASE);
    const r = await resolveOperatorRoles(aws, withAnswers({ operatorRoles: "existing" }));
    expect(r).toMatchObject({ ok: true, roles: "existing", source: "answer", plan: null });
    expect(aws.calls).toEqual([]);
  });

  it("follow an answer of create only when no role of that name exists, and name the roles that do", async () => {
    const free = await resolveOperatorRoles(account([]), withAnswers({ operatorRoles: "create" }));
    expect(free).toMatchObject({ ok: true, roles: "create", source: "answer", plan: null });
    const r = await resolveOperatorRoles(account(BASE), withAnswers({ operatorRoles: "create" }));
    expect(r.ok).toBe(false);
    if (r.ok) throw new Error("ok");
    expect(r.unread).toContain(
      "operatorRoles create was answered, but wardensec-analyst, wardensec-auditor, wardensec-iac-deploy, wardensec-operator already exist",
    );
    // The policy-check role counts only when a repository is named.
    expect(
      await resolveOperatorRoles(account(["wardensec-policy-check"]), withAnswers({ operatorRoles: "create" })),
    ).toMatchObject({ ok: true });
    expect(
      (
        await resolveOperatorRoles(
          account(["wardensec-policy-check"]),
          withAnswers({ operatorRoles: "create", policyCheckRepository: "acme/infra" }),
        )
      ).ok,
    ).toBe(false);
  });

  it("follow an answer of create over the base's own roles, which exist because it made them", async () => {
    const aws = account(BASE, { status: "CREATE_COMPLETE", operatorRoles: "create" });
    expect(await resolveOperatorRoles(aws, withAnswers({ operatorRoles: "create" }))).toMatchObject({
      ok: true,
      roles: "create",
    });
    expect(aws.calls.some((c) => c.action === "GetRole")).toBe(false);
  });

  it("stay what the base made: its own roles exist now and must not read as the account's", async () => {
    const made = await resolveOperatorRoles(
      account(BASE, { status: "CREATE_COMPLETE", operatorRoles: "create" }),
      ANSWERS,
    );
    expect(made).toMatchObject({ ok: true, roles: "create", source: "stack", plan: null });
    const kept = await resolveOperatorRoles(
      account(BASE, { status: "UPDATE_COMPLETE", operatorRoles: "existing" }),
      ANSWERS,
    );
    expect(kept).toMatchObject({ ok: true, roles: "existing", source: "stack" });
    // An empty review shell holds nothing: IAM decides.
    expect(await resolveOperatorRoles(account(BASE, { status: "REVIEW_IN_PROGRESS" }), ANSWERS)).toMatchObject({
      ok: true,
      roles: "existing",
      source: "iam",
    });
  });

  it("stay what the base holds while it is being made, updated or rolled back, never what IAM says of the roles it is making", async () => {
    for (const status of [
      "CREATE_IN_PROGRESS",
      "UPDATE_IN_PROGRESS",
      "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS",
      "UPDATE_ROLLBACK_IN_PROGRESS",
      "UPDATE_ROLLBACK_FAILED",
      "ROLLBACK_COMPLETE",
      "ROLLBACK_FAILED",
      "DELETE_FAILED",
    ]) {
      for (const operatorRoles of ["create", "existing"] as const) {
        const aws = account(BASE, { status, operatorRoles });
        const r = await resolveOperatorRoles(aws, ANSWERS);
        expect(r, `${status} ${operatorRoles}`).toMatchObject({ ok: true, roles: operatorRoles, source: "stack" });
        expect(aws.calls.some((c) => c.action === "GetRole")).toBe(false);
      }
    }
  });

  it("read no IAM when the base was given existing roles, so a refused GetRole cannot block a settled plan", async () => {
    const aws = account([], { status: "CREATE_COMPLETE", operatorRoles: "existing" });
    const r = await resolveOperatorRoles(aws, ANSWERS);
    expect(r).toMatchObject({ ok: true, roles: "existing", source: "stack" });
    if (!r.ok) throw new Error("not ok");
    expect(r.plan).toBe("read from stack wardensec-base: this step keeps the operator roles it was given as existing");
    expect(aws.calls.some((c) => c.action === "GetRole")).toBe(false);
  });

  it("make no plan, and never read IAM instead, when the base cannot be read; a base with no value keeps the default", async () => {
    for (const code of ["AccessDenied", "Throttling", "Timeout"]) {
      const aws = account(BASE, new AwsCallError("cloudformation", "DescribeStacks", code, 400));
      const r = await resolveOperatorRoles(aws, ANSWERS);
      expect(r.ok).toBe(false);
      if (r.ok) throw new Error("ok");
      expect(r.unread).toContain(`cloudformation:DescribeStacks of wardensec-base failed (${code})`);
      expect(aws.calls.some((c) => c.action === "GetRole")).toBe(false);
    }
    // A base with no value is another release's: the template default stands and A02's own check refuses the stack.
    const aws = account(BASE, { status: "CREATE_COMPLETE" });
    expect(await resolveOperatorRoles(aws, ANSWERS)).toMatchObject({ ok: true, roles: "create", source: "stack" });
    expect(aws.calls.some((c) => c.action === "GetRole")).toBe(false);
  });

  it("refuse roles at a path other than /, which Warden's self-protection does not cover", async () => {
    const r = await resolveOperatorRoles(account(BASE, undefined, { "wardensec-operator": "/legacy/" }), ANSWERS);
    expect(r.ok).toBe(false);
    if (r.ok) throw new Error("ok");
    expect(r.unread).toContain("at path /: wardensec-operator");
  });

  it("do not keep roles the answers cannot reach: permission sets and a policy-check repository apply to roles the base makes", async () => {
    const sets = await resolveOperatorRoles(account(BASE), withAnswers({ operatorPermissionSets: "Admin" }));
    expect(sets.ok).toBe(false);
    if (sets.ok) throw new Error("ok");
    expect(sets.unread).toContain("operatorPermissionSets applies only to roles wardensec-base makes");
    expect(sets.unread).toContain("Answer operatorRoles existing");
    const repo = await resolveOperatorRoles(account(ALL), withAnswers({ policyCheckRepository: "acme/infra" }));
    expect(repo.ok).toBe(false);
    // Said outright, they are kept as they are.
    expect(
      await resolveOperatorRoles(
        account(BASE),
        withAnswers({ operatorRoles: "existing", operatorPermissionSets: "Admin" }),
      ),
    ).toMatchObject({ ok: true, roles: "existing" });
  });

  it("make no plan when IAM would not be read", async () => {
    const aws = recordingAws({
      "iam:GetRole": () => {
        throw new AwsCallError("iam", "GetRole", "AccessDenied", 403);
      },
      "cloudformation:DescribeStacks": () => {
        throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400);
      },
    });
    const r = await resolveOperatorRoles(aws, ANSWERS);
    expect(r).toMatchObject({ ok: false });
    if (r.ok) throw new Error("ok");
    expect(r.unread).toContain("iam:GetRole of wardensec-analyst was refused (AccessDenied)");
  });
});

describe.each([
  "arn:aws:iam::111122223333:user/Installer",
  "arn:aws:sts::111122223333:assumed-role/Administrator/setup",
])("supplied role admission for %s", (caller) => {
  it.each([
    "*",
    { AWS: "*" },
    { AWS: ["arn:aws:iam::111122223333:root", "arn:aws:iam::444455556666:role/External"] },
    { Federated: "arn:aws:iam::444455556666:saml-provider/Other" },
  ])("refuses unsafe trust %j", async (principal) => {
    const aws = account(THREE, undefined, {}, principal);
    expect(await resolveOperatorRoles(aws, withAnswers({ operatorRoles: "existing" }), caller)).toMatchObject({
      ok: false,
      unread: expect.stringContaining("principals in this account"),
    });
  });

  it("discloses the admitted federation and its missing MFA key", async () => {
    const provider = "arn:aws:iam::111122223333:saml-provider/People";
    const aws = account(THREE, { status: "CREATE_COMPLETE", operatorRoles: "existing" }, {}, { Federated: provider });
    const result = await resolveOperatorRoles(aws, ANSWERS, caller);
    expect(result).toMatchObject({
      ok: true,
      roles: "existing",
      plan: expect.stringContaining(
        `wardensec-operator trusts ${provider}. Its federated trust has no AWS MFA condition.`,
      ),
    });
  });
});

describe.each([
  {
    source: "explicit choice",
    answers: withAnswers({ operatorRoles: "existing", policyCheckRepository: "acme/infra" }),
    base: undefined,
    names: FOUR,
  },
  {
    source: "existing stack",
    answers: withAnswers({ policyCheckRepository: "acme/infra" }),
    base: { status: "CREATE_COMPLETE", operatorRoles: "existing" },
    names: FOUR,
  },
  { source: "IAM discovery", answers: ANSWERS, base: undefined, names: THREE },
])("supplied operator roles from $source", ({ answers, base, names }) => {
  const caller = "arn:aws:sts::111122223333:assumed-role/Administrator/setup";

  it("keeps the named roles at the root path and discloses their trust", async () => {
    expect(THREE).toEqual(OPERATOR_ROLE_NAMES);
    expect(FOUR).toEqual([...OPERATOR_ROLE_NAMES, POLICY_CHECK_ROLE]);
    const aws = account(names, base);
    const result = await resolveOperatorRoles(aws, answers, caller);
    expect(result).toMatchObject({ ok: true, roles: "existing", source: "iam" });
    if (!result.ok) throw new Error(result.unread);
    for (const name of names) expect(result.plan).toContain(`${name} trusts arn:aws:iam::111122223333:role/People.`);
    expect(aws.calls.filter((c) => c.action === "GetRole").map((c) => c.input.RoleName)).toEqual(names);
  });

  it("refuses each role at a different path or with different capitalization", async () => {
    for (const name of names) {
      for (const [variant, aws] of [
        ["path", account(names, base, { [name]: "/legacy/" })],
        ["case", account(names, base, {}, undefined, [], { [name]: name.toUpperCase() })],
        ["prefix case", account(names, base, {}, undefined, [], { [name]: name.replace("wardensec-", "Wardensec-") })],
      ] as const) {
        const result = await resolveOperatorRoles(aws, answers, caller);
        expect(result, `${name} ${variant}`).toEqual({
          ok: false,
          unread: expect.stringMatching(`at path /: ${name}$`),
        });
      }
    }
  });
});

it.each(["explicit", "stack", "inferred"])(
  "refuses supplied people roles whose trust denies every admission (%s)",
  async (choice) => {
    const principal = { AWS: "arn:aws:iam::111122223333:role/People" };
    const aws = account(
      THREE,
      choice === "stack" ? { status: "CREATE_COMPLETE", operatorRoles: "existing" } : undefined,
      {},
      principal,
      [{ Effect: "Deny", Action: "sts:*", Principal: "*" }],
    );
    const answers = choice === "explicit" ? withAnswers({ operatorRoles: "existing" }) : ANSWERS;
    const result = await resolveOperatorRoles(
      aws,
      answers,
      "arn:aws:sts::111122223333:assumed-role/Administrator/setup",
    );
    expect(result).toMatchObject({ ok: false, unread: expect.stringContaining("explicitly denies") });
    expect(aws.calls.filter((c) => c.action === "GetRole").map((c) => c.input.RoleName)).toEqual(THREE);
  },
);

it("reads supplied trust again after approval and rejects drift with the same visible principal", async () => {
  const caller = "arn:aws:sts::111122223333:assumed-role/Administrator/setup";
  const answers = withAnswers({ operatorRoles: "existing" });
  const approved = await resolveOperatorRoles(account(THREE), answers, caller);
  if (!approved.ok || !approved.trustSha256) throw new Error("No approved trust");
  const unchanged = account(THREE);
  expect(await readApprovedPeopleTrust(unchanged, answers, caller, approved.trustSha256)).toBeNull();
  expect(unchanged.calls.map((call) => call.input.RoleName)).toEqual(THREE);

  const changed = account(THREE, undefined, {}, undefined, [
    {
      Effect: "Deny",
      Action: "sts:AssumeRole",
      Principal: { AWS: "arn:aws:iam::111122223333:user/Other" },
    },
  ]);
  expect(await readApprovedPeopleTrust(changed, answers, caller, approved.trustSha256)).toContain(
    "changed after approval",
  );
  expect(changed.calls.map((call) => call.input.RoleName)).toEqual(THREE);
});

it.each([
  { allowed: "111122223333", denied: "arn:aws:iam::111122223333:root", outcome: false },
  { allowed: "arn:aws:iam::111122223333:role/People", denied: "111122223333", outcome: false },
  { allowed: "arn:aws:iam::111122223333:role/People", denied: "arn:aws:iam::111122223333:user/Other", outcome: true },
])("uses account delegation when deciding whether the deny covers $allowed", async ({ allowed, denied, outcome }) => {
  const aws = account(THREE, undefined, {}, { AWS: allowed }, [
    {
      Effect: "Deny",
      Action: "sts:AssumeRole",
      Principal: { AWS: denied },
    },
  ]);
  const caller = "arn:aws:sts::111122223333:assumed-role/Administrator/setup";
  const result = await resolveOperatorRoles(aws, withAnswers({ operatorRoles: "existing" }), caller);
  expect(result.ok).toBe(outcome);
});

const people = { AWS: "arn:aws:iam::111122223333:role/People" };
const assume = { Action: "sts:AssumeRole", Principal: people };
const trustFor = (statements: readonly Record<string, unknown>[]) =>
  resolveOperatorRoles(
    recordingAws({
      "iam:GetRole": ({ RoleName }) => ({
        Role: {
          Arn: `arn:aws:iam::111122223333:role/${String(RoleName)}`,
          AssumeRolePolicyDocument: JSON.stringify({ Statement: statements }),
        },
      }),
    }),
    withAnswers({ operatorRoles: "existing" }),
    "arn:aws:sts::111122223333:assumed-role/Administrator/setup",
  );

it("refuses unsupported NotPrincipal role trust even when an admission appears exempt", async () => {
  for (const AWS of [people.AWS, "arn:aws:iam::111122223333:role/BreakGlass"]) {
    expect(
      await trustFor([
        { Effect: "Allow", ...assume },
        { Effect: "Deny", Action: assume.Action, NotPrincipal: { AWS } },
      ]),
    ).toMatchObject({ ok: false, unread: expect.stringContaining("NotPrincipal") });
  }
  expect(await trustFor([{ Effect: "Allow", ...assume }])).toMatchObject({ ok: true });
});

it.each([
  ["Bool", "aws:MultiFactorAuthPresent", true, "true", false],
  ["NumericLessThanEquals", "aws:MultiFactorAuthAge", 900, "900", 300],
] as const)(
  "uses JSON %s condition scalars to prove which admissions a deny covers",
  async (op, key, allowed, same, different) => {
    const allow = { Effect: "Allow", ...assume, Condition: { [op]: { [key]: allowed } } };
    const deny = (value: string | number | boolean) => ({
      Effect: "Deny",
      ...assume,
      Condition: { [op]: { [key]: value } },
    });
    expect(await trustFor([allow, deny(same)])).toMatchObject({
      ok: false,
      unread: expect.stringContaining("explicitly denies"),
    });
    expect(await trustFor([allow, deny(different)])).toMatchObject({ ok: true });
  },
);

it.each(["blocked", "action-mismatched"] as const)("omits the MFA warning for a %s federation", async (caseName) => {
  const provider = "arn:aws:iam::111122223333:saml-provider/People";
  const federation = { Action: "sts:AssumeRoleWithSAML", Principal: { Federated: provider } };
  const result = await trustFor([
    { Effect: "Allow", ...assume },
    { Effect: "Allow", ...federation, ...(caseName === "action-mismatched" ? { Action: "sts:AssumeRole" } : {}) },
    ...(caseName === "blocked" ? [{ Effect: "Deny", ...federation }] : []),
  ]);
  expect(result).toMatchObject({ ok: true, plan: expect.stringContaining(people.AWS) });
  if (!result.ok) return;
  expect(result.plan).not.toContain(provider);
  expect(result.plan).not.toContain("no AWS MFA condition");
});

it("offers the same single-code administrator path on the plan and refusal", () => {
  const user = "arn:aws:iam::111122223333:user/operator";
  for (const text of [
    iamUserPeopleRoleDisclosure(user),
    iamUserPeopleRoleProblem(user, { ok: false, unread: "unread" }),
  ])
    expect(text).toMatch(/you can also assume an administrator role with one MFA code.*at least 2 hours/);
  expect(iamUserPeopleRoleDisclosure(user)).toContain("Run setup with the profile for that role.");
  expect(iamUserPeopleRoleProblem(user, { ok: false, unread: "unread" })).toContain(
    "Run setup with the profile for that role.",
  );
});
