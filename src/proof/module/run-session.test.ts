import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ADMIN, denyingSids, evaluate, type PolicyDoc } from "../policy-eval.js";
import { renderRunSession } from "../session.js";
import { contextEntries, disagreements, type SimDecision, type SimulateInput } from "../simulate.js";
import { moduleNames } from "./names.js";
import {
  BOUNDED_GRANTS,
  examples,
  RUN_SESSION_DENIED,
  RUN_SOURCE_PATTERN,
  runSessionEscapes,
  runSessionPolicy,
  runSessionTrust,
} from "./run-session.js";
import { runSessionReachEscapes, runSessionReachPolicy, UNSCOPED_READS } from "./run-session-reach.js";
import { TrustShapeError, trustAdmits } from "./trust.js";

const HUB = "111111111111";
const n = moduleNames(HUB, "eu-west-1");
const policy = runSessionPolicy(n);
const trust = runSessionTrust(n);
const reach = runSessionReachPolicy(n);
const escapes = runSessionEscapes(n);
const reachEscapes = runSessionReachEscapes(n);

// IAM's simulator answers for every question, as the fixture records them (the sandbox run R1 records them live from
// iam:SimulateCustomPolicy with the same documents); a question with no line here fails the suite.
const SIM: Record<string, SimDecision> = JSON.parse(
  readFileSync(new URL("./__fixtures__/run-session-sim.json", import.meta.url), "utf8"),
);
const REACH_SIM: Record<string, SimDecision> = JSON.parse(
  readFileSync(new URL("./__fixtures__/run-session-reach-sim.json", import.meta.url), "utf8"),
);

/** The simulator's recorded answers, looked up by the question each SimulateInput asks. */
function recorded(questions: typeof escapes, answers: Record<string, SimDecision>) {
  const key = (action: string, resource: string, entries: unknown) => JSON.stringify([action, resource, entries]);
  const names = new Map(
    questions.map((e) => [key(e.request.action, e.request.resource, contextEntries(e.request)), e.name]),
  );
  expect(names.size).toBe(questions.length);
  return (i: SimulateInput): Promise<SimDecision> => {
    const name = names.get(key(i.ActionNames[0], i.ResourceArns[0], i.ContextEntries));
    const answer = name === undefined ? undefined : answers[name];
    if (answer === undefined) throw new Error(`no recorded answer for ${i.ActionNames[0]} on ${i.ResourceArns[0]}`);
    return Promise.resolve(answer);
  };
}

describe("R1b's trust", () => {
  const r1 = { principal: n.runnerRoleArn, kind: "AWS" as const };
  const pinned = {
    "sts:SourceIdentity": "wdr-abc123",
    "aws:PrincipalAccount": HUB,
    "lambda:SourceFunctionArn": n.functionArn,
  };

  it("admits R1 from the runner function with a run source identity", () => {
    expect(trustAdmits(trust, r1, "sts:AssumeRole", pinned)).toBe(true);
    expect(trustAdmits(trust, r1, "sts:SetSourceIdentity", pinned)).toBe(true);
  });

  it("admits no other principal, whatever it presents", () => {
    for (const principal of [
      `arn:aws:iam::${HUB}:role/OrgAdmin`,
      n.executorRoleArn,
      n.runSessionRoleArn,
      `arn:aws:iam::${HUB}:role/wardensec-proof/foothold-abc123-1`,
      `arn:aws:iam::222222222222:role/wardensec-proof/Proof-Runner`,
      `arn:aws:iam::${HUB}:role/Proof-Runner`,
      `arn:aws:iam::${HUB}:user/alice`,
    ]) {
      expect(trustAdmits(trust, { principal, kind: "AWS" }, "sts:AssumeRole", pinned), principal).toBe(false);
    }
    for (const principal of ["lambda.amazonaws.com", "ecs-tasks.amazonaws.com", "cloudformation.amazonaws.com"]) {
      expect(trustAdmits(trust, { principal, kind: "Service" }, "sts:AssumeRole", pinned), principal).toBe(false);
    }
  });

  it("refuses R1 without each source pin", () => {
    for (const key of Object.keys(pinned)) {
      const ctx: Record<string, string> = { ...pinned };
      delete ctx[key];
      expect(trustAdmits(trust, r1, "sts:AssumeRole", ctx), key).toBe(false);
    }
    expect(trustAdmits(trust, r1, "sts:AssumeRole", { ...pinned, "sts:SourceIdentity": "wdp-abc123-1" })).toBe(false);
    expect(trustAdmits(trust, r1, "sts:AssumeRole", { ...pinned, "aws:PrincipalAccount": "222222222222" })).toBe(false);
    expect(
      trustAdmits(trust, r1, "sts:AssumeRole", {
        ...pinned,
        "lambda:SourceFunctionArn": `arn:aws:lambda:eu-west-1:${HUB}:function:other`,
      }),
    ).toBe(false);
  });

  it("admits only the assume calls, never a web identity or a session tag", () => {
    for (const action of ["sts:AssumeRoleWithWebIdentity", "sts:AssumeRoleWithSAML", "sts:TagSession"]) {
      expect(trustAdmits(trust, r1, action, pinned), action).toBe(false);
    }
  });

  it("names R1 exactly and no account root or wildcard", () => {
    const text = JSON.stringify(trust);
    expect(text).not.toContain(":root");
    expect(text).not.toMatch(/"AWS":"\*"/);
    expect(trust.Statement).toHaveLength(1);
    expect(trust.Statement[0]?.Condition?.StringLike?.["sts:SourceIdentity"]).toBe(RUN_SOURCE_PATTERN);
  });

  it("the trust evaluator refuses a trust it cannot read exactly", () => {
    const bad = (Principal: unknown): PolicyDoc => ({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal, Action: "sts:AssumeRole" }],
    });
    expect(() => trustAdmits(bad("*"), r1, "sts:AssumeRole")).toThrow(TrustShapeError);
    expect(() => trustAdmits(bad({ AWS: "*" }), r1, "sts:AssumeRole")).toThrow(TrustShapeError);
    const root = bad({ AWS: `arn:aws:iam::${HUB}:root` });
    expect(trustAdmits(root, r1, "sts:AssumeRole")).toBe(true);
  });
});

describe("R1b's identity policy", () => {
  // The escape questions, asked of R1b's two managed policies alone and with an administrator policy beside them.
  for (const [label, docs] of [
    ["alone", [policy, reach]],
    ["with an administrator policy attached", [policy, reach, ADMIN]],
  ] as const) {
    it(`answers every escape question as wanted, ${label}`, () => {
      for (const e of escapes) {
        const d = evaluate({ identity: docs, boundary: null }, e.request);
        expect(d, e.name).toBe(e.want === "allow" ? "allow" : "explicit_deny");
      }
    });
  }

  it("agrees with the simulator's recorded answers on every question", async () => {
    expect(Object.keys(SIM).sort()).toEqual(escapes.map((e) => e.name).sort());
    const sim = recorded(escapes, SIM);
    // R1b carries no boundary: an allow-everything ceiling leaves the identity policies to decide.
    for (const identity of [
      [policy, reach],
      [policy, reach, ADMIN],
    ])
      expect(await disagreements(sim, { identity, boundary: ADMIN, session: null }, escapes)).toEqual([]);
  });

  it("denies every named action on any resource, even with an administrator policy attached", () => {
    for (const a of RUN_SESSION_DENIED.flatMap(examples)) {
      for (const resource of ["*", n.boundaryArn, n.runSessionRoleArn, `arn:aws:iam::${HUB}:role/wardensec-proof/x`]) {
        const r = { action: a, resource, context: { "iam:PermissionsBoundary": n.boundaryArn } };
        expect(evaluate({ identity: [policy, ADMIN], boundary: null }, r), `${a} ${resource}`).toBe("explicit_deny");
      }
    }
  });

  it("refuses a create or grant without the boundary on any proof principal", () => {
    for (const action of BOUNDED_GRANTS.map((g) => g.replace("*", "Role"))) {
      const r = {
        action,
        resource: `arn:aws:iam::${HUB}:role/wardensec-proof/foothold-abc123-2`,
        context: { "aws:RequestTag/wardensec-proof": "abc123" },
      };
      expect(evaluate({ identity: [policy, ADMIN], boundary: null }, r), action).toBe("explicit_deny");
      expect(denyingSids([policy], r), action).toContain("BoundaryOnGrant");
    }
  });

  it("never reaches the module's own principals", () => {
    for (const name of ["Proof-Runner", "Proof-RunSession", "Proof-Executor", "Proof-PodExec", "Proof-Stop"]) {
      for (const action of [
        "iam:DeleteRole",
        "iam:PutRolePolicy",
        "iam:AttachRolePolicy",
        "iam:TagRole",
        "iam:UntagRole",
      ]) {
        const r = {
          action,
          resource: `arn:aws:iam::${HUB}:role/wardensec-proof/${name}`,
          context: { "iam:PermissionsBoundary": n.boundaryArn },
        };
        expect(evaluate({ identity: [policy, ADMIN], boundary: null }, r), `${action} ${name}`).toBe("explicit_deny");
      }
    }
  });

  it("names no account but the hub and no wildcard action on IAM in an Allow", () => {
    const text = JSON.stringify(policy.Statement.filter((s) => s.Effect === "Allow"));
    for (const m of text.matchAll(/:(\d{12}):/g)) expect(m[1]).toBe(HUB);
    expect(text).not.toContain('"iam:*"');
    expect(text).not.toContain('"*:*"');
    expect(policy.Statement.filter((s) => s.Effect === "Allow").every((s) => s.Resource !== "*")).toBe(true);
  });

  it("fits AWS's managed-policy cap", () => {
    expect(JSON.stringify(policy).length).toBeLessThanOrEqual(6144);
    expect(JSON.stringify(runSessionPolicy(moduleNames(HUB, "ap-southeast-5"))).length).toBeLessThanOrEqual(6144);
  });
});

describe("R1b's reach policy", () => {
  for (const [label, docs] of [
    ["alone", [policy, reach]],
    ["with an administrator policy attached", [policy, reach, ADMIN]],
  ] as const) {
    it(`answers every reach question as wanted, ${label}`, () => {
      for (const e of reachEscapes) {
        const d = evaluate({ identity: docs, boundary: null }, e.request);
        expect(d, e.name).toBe(e.want === "allow" ? "allow" : "explicit_deny");
      }
    });
  }

  it("agrees with the simulator's recorded answers on every reach question", async () => {
    expect(Object.keys(REACH_SIM).sort()).toEqual(reachEscapes.map((e) => e.name).sort());
    const sim = recorded(reachEscapes, REACH_SIM);
    for (const identity of [
      [policy, reach],
      [policy, reach, ADMIN],
    ])
      expect(await disagreements(sim, { identity, boundary: ADMIN, session: null }, reachEscapes)).toEqual([]);
  });

  it("asks no question the first policy's questions already ask", () => {
    const names = new Set(escapes.map((e) => e.name));
    for (const e of reachEscapes) expect(names.has(e.name), e.name).toBe(false);
  });

  it("names no account but the hub, and a wildcard resource only for listings AWS scopes no further", () => {
    const allows = reach.Statement.filter((s) => s.Effect === "Allow");
    for (const m of JSON.stringify(allows).matchAll(/:(\d{12}):/g)) expect(m[1]).toBe(HUB);
    for (const s of allows.filter((x) => x.Resource === "*")) {
      const actions = [s.Action].flat();
      const conditioned = s.Condition !== undefined;
      for (const a of actions)
        expect(conditioned || (UNSCOPED_READS as readonly string[]).includes(a as string), a).toBe(true);
    }
  });

  it("fits AWS's managed-policy cap", () => {
    expect(JSON.stringify(reach).length).toBeLessThanOrEqual(6144);
    expect(JSON.stringify(runSessionReachPolicy(moduleNames(HUB, "ap-southeast-5"))).length).toBeLessThanOrEqual(6144);
  });
});

describe("the run session policy pins the run tag's value", () => {
  const session = renderRunSession({
    run: "abc123",
    window: { start: "2026-11-01T10:00:00Z", end: "2026-11-01T14:00:00Z" },
    templateUrl: `https://${n.bucket}.s3.eu-west-1.amazonaws.com/proof/abc123/arena-${"0".repeat(64)}.json`,
  });
  const at = { "aws:CurrentTime": "2026-11-01T11:00:00Z", "aws:CalledViaFirst": "cloudformation.amazonaws.com" };
  const create = (tag: string | null) => ({
    action: "iam:CreateRole",
    resource: `arn:aws:iam::${HUB}:role/wardensec-proof/foothold-abc123-1`,
    context: {
      ...at,
      "iam:PermissionsBoundary": n.boundaryArn,
      ...(tag === null ? {} : { "aws:RequestTag/wardensec-proof": tag }),
    },
  });

  it("lets the run's own tag through and refuses another run's or none", () => {
    const p = { identity: [policy], boundary: null, session };
    expect(evaluate(p, create("abc123"))).toBe("allow");
    expect(evaluate(p, create("zzz999"))).toBe("explicit_deny");
    expect(evaluate(p, create("proof-module"))).toBe("explicit_deny");
    expect(evaluate(p, create(null))).toBe("explicit_deny");
  });

  it("stays under AWS's session-policy limit", () => {
    expect(JSON.stringify(session).length).toBeLessThanOrEqual(2048);
  });
});
