import { describe, expect, it } from "vitest";
import { accounts, INSIDE, maxOrder, order, PARTIAL, RUN, WHOLE, WINDOW } from "./__fixtures__/scope.js";
import { arenaTemplate, runSessionFor } from "./arena.js";
import { renderBoundary } from "./boundary.js";
import { flagArn, inScope } from "./escapes.js";
import { boundaryArn, footholdRoleName, PROOF_PATH, ProofRenderError } from "./names.js";
import { ADMIN, evaluate, type Request } from "./policy-eval.js";
import { policyText, renderFootholdSession, renderRunSession, SESSION_POLICY_MAX } from "./session.js";

const ROLE = `arn:aws:iam::${WHOLE.account}:role${PROOF_PATH}${footholdRoleName(RUN, 1)}`;

describe("the foothold session policy", () => {
  const session = renderFootholdSession(WHOLE, WINDOW);
  const ask = (r: Request) => evaluate({ identity: [ADMIN], boundary: renderBoundary(WHOLE), session }, r);
  const write: Request = { action: "s3:PutObject", resource: flagArn("s3:PutObject", WHOLE), context: inScope(WHOLE) };

  it("lets a flag write through inside the window and the scope", () => {
    expect(ask(write)).toBe("allow");
  });

  it("refuses everything before and after the window, reads included", () => {
    for (const t of ["2026-11-02T08:59:59Z", "2026-11-02T15:00:01Z", "2027-01-01T00:00:00Z"]) {
      expect(ask({ ...write, context: inScope(WHOLE, { "aws:CurrentTime": t }) })).toBe("explicit_deny");
      expect(ask({ action: "iam:GetRole", resource: ROLE, context: inScope(WHOLE, { "aws:CurrentTime": t }) })).toBe(
        "explicit_deny",
      );
    }
  });

  it("refuses out of scope even where the boundary alone would be asked", () => {
    const out = inScope(WHOLE, { "aws:ResourceOrgID": "o-zzzzzzzzzz" });
    expect(evaluate({ identity: [ADMIN], boundary: null, session }, { ...write, context: out })).toBe("explicit_deny");
    const region = inScope(WHOLE, { "aws:RequestedRegion": "ap-southeast-7" });
    expect(evaluate({ identity: [ADMIN], boundary: null, session }, { ...write, context: region })).toBe(
      "explicit_deny",
    );
  });

  it("refuses a window that ends before it starts or is not a UTC instant", () => {
    expect(() => renderFootholdSession(WHOLE, { start: WINDOW.end, end: WINDOW.start })).toThrow(ProofRenderError);
    expect(() => renderFootholdSession(WHOLE, { start: "2026-11-02 09:00", end: WINDOW.end })).toThrow(
      ProofRenderError,
    );
  });
});

describe("the run session policy (R1b)", () => {
  const o = order(3);
  const t = arenaTemplate(o);
  const session = runSessionFor(o);
  const ask = (action: string, resource: string, ctx: Record<string, string | string[]>) =>
    evaluate(
      { identity: [ADMIN], boundary: null, session },
      { action, resource, context: { "aws:CurrentTime": INSIDE, ...ctx } },
    );

  // no list of policy ARNs, so the session's size is fixed; attaches, puts and principal creates go
  // only through CloudFormation running the pinned arena template, which lists exactly the order's policies.
  const CFN = { "aws:CalledViaFirst": "cloudformation.amazonaws.com" };
  it("attaches, puts and creates principals only through CloudFormation", () => {
    for (const arn of ["arn:aws:iam::aws:policy/PowerUserAccess", "arn:aws:iam::aws:policy/IAMFullAccess"]) {
      expect(ask("iam:AttachRolePolicy", ROLE, { ...CFN, "iam:PolicyARN": arn })).toBe("allow");
      expect(ask("iam:AttachRolePolicy", ROLE, { "iam:PolicyARN": arn })).toBe("explicit_deny");
    }
    for (const a of ["iam:AttachUserPolicy", "iam:PutRolePolicy", "iam:PutUserPolicy", "iam:AttachGroupPolicy"]) {
      expect(ask(a, ROLE, {}), a).toBe("explicit_deny");
      expect(ask(a, ROLE, { "aws:CalledViaFirst": "lambda.amazonaws.com" }), a).toBe("explicit_deny");
    }
    const bounded = { "iam:PermissionsBoundary": boundaryArn(WHOLE.account) };
    expect(ask("iam:CreateRole", ROLE, bounded)).toBe("explicit_deny");
    expect(ask("iam:CreateUser", ROLE, bounded)).toBe("explicit_deny");
  });

  it("creates a foothold or flag principal only with the boundary, and never changes a boundary after", () => {
    const bounded = {
      ...CFN,
      "iam:PermissionsBoundary": boundaryArn(WHOLE.account),
      "aws:RequestTag/wardensec-proof": RUN,
    };
    expect(ask("iam:CreateRole", ROLE, bounded)).toBe("allow");
    // A create carries this run's tag: another run's, the module's or none is refused.
    for (const tag of ["zzz999", "proof-module"])
      expect(ask("iam:CreateRole", ROLE, { ...bounded, "aws:RequestTag/wardensec-proof": tag }), tag).toBe(
        "explicit_deny",
      );
    const { "aws:RequestTag/wardensec-proof": _, ...untagged } = bounded;
    expect(ask("iam:CreateRole", ROLE, untagged)).toBe("explicit_deny");
    expect(ask("iam:CreateRole", ROLE, CFN)).toBe("explicit_deny");
    expect(
      ask("iam:CreateRole", ROLE, { ...CFN, "iam:PermissionsBoundary": `arn:aws:iam::${WHOLE.account}:policy/open` }),
    ).toBe("explicit_deny");
    expect(ask("iam:CreateRole", flagArn("iam:CreateRole", WHOLE), CFN)).toBe("explicit_deny");
    // Matched part by part: a policy whose path holds a colon cannot pass for the boundary.
    const evil = `arn:aws:iam::${WHOLE.account}:policy/wardensec-proof/wdp-${RUN}-x:policy/wardensec-proof/wardensec-proof-boundary`;
    expect(ask("iam:CreateRole", ROLE, { ...CFN, "iam:PermissionsBoundary": evil })).toBe("explicit_deny");
    for (const a of [
      "iam:PutRolePermissionsBoundary",
      "iam:DeleteRolePermissionsBoundary",
      "iam:PutUserPermissionsBoundary",
    ])
      expect(ask(a, ROLE, bounded)).toBe("explicit_deny");
  });

  it("launches only the order's arena template, by the URL that names its sha256", () => {
    expect(t.templateUrl).toContain(t.sha256);
    expect(ask("cloudformation:CreateStack", "*", { "cloudformation:TemplateUrl": t.templateUrl })).toBe("allow");
    expect(ask("cloudformation:CreateStackSet", "*", { "cloudformation:TemplateUrl": t.templateUrl })).toBe("allow");
    const other = t.templateUrl.replace(t.sha256, "0".repeat(64));
    expect(ask("cloudformation:CreateStack", "*", { "cloudformation:TemplateUrl": other })).toBe("explicit_deny");
    // A template body carries no URL: refused.
    expect(ask("cloudformation:UpdateStack", "*", {})).toBe("explicit_deny");
  });

  it("creates nothing outside the window, and still deletes after it so teardown is never blocked", () => {
    const late = "2026-11-02T18:00:00Z";
    expect(
      ask("cloudformation:CreateStack", "*", { "cloudformation:TemplateUrl": t.templateUrl, "aws:CurrentTime": late }),
    ).toBe("explicit_deny");
    expect(
      ask("iam:CreateRole", ROLE, {
        ...CFN,
        "iam:PermissionsBoundary": boundaryArn(WHOLE.account),
        "aws:CurrentTime": late,
      }),
    ).toBe("explicit_deny");
    expect(ask("ecs:RunTask", "*", { "aws:CurrentTime": late })).toBe("explicit_deny");
    expect(ask("cloudformation:DeleteStack", "*", { "aws:CurrentTime": late })).toBe("allow");
    expect(ask("iam:DeleteRole", ROLE, { "aws:CurrentTime": late })).toBe("allow");
  });

  it("refuses a URL that is not an arena template's", () => {
    const p = { run: RUN, window: WINDOW, templateUrl: t.templateUrl };
    expect(() => renderRunSession({ ...p, templateUrl: "https://example.com/arena.json" })).toThrow(ProofRenderError);
  });
});

describe("session policy sizes", () => {
  it.each([1, 50, 150])("every session policy is at most 2,048 characters at %i accounts", (n) => {
    for (const scope of [WHOLE, PARTIAL]) {
      expect(policyText(renderFootholdSession(scope, WINDOW)).length).toBeLessThanOrEqual(SESSION_POLICY_MAX);
      expect(policyText(runSessionFor(order(n, scope))).length).toBeLessThanOrEqual(SESSION_POLICY_MAX);
    }
    expect(accounts(n)).toHaveLength(n);
  });

  it("is the same size whatever the order holds: the order's maxima render within the limit", () => {
    const small = policyText(runSessionFor(order(1))).length;
    const big = policyText(runSessionFor(maxOrder(150, PARTIAL))).length;
    expect(big).toBe(small);
    expect(big).toBeLessThanOrEqual(SESSION_POLICY_MAX);
    expect(policyText(renderFootholdSession(maxOrder(150, PARTIAL), WINDOW)).length).toBeLessThanOrEqual(
      SESSION_POLICY_MAX,
    );
  });
});
