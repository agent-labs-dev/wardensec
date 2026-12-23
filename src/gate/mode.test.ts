import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseTemplateStrict } from "../release/canon.js";
import {
  BOOTSTRAP_WINDOW_MS,
  bootstrapRoleProof,
  bootstrapWindow,
  bootstrapWindowState,
  CLOSE_PROOF_NEXT,
  gateRoleReduction,
  narrowingChanges,
} from "./mode.js";

it.each([
  ["yes", BOOTSTRAP_WINDOW_MS - 1, { kind: "open", expiresMs: BOOTSTRAP_WINDOW_MS }],
  ["yes", BOOTSTRAP_WINDOW_MS, { kind: "expired_marker_unclosed", expiresMs: BOOTSTRAP_WINDOW_MS }],
  ["yes", BOOTSTRAP_WINDOW_MS + 3_600_000, { kind: "expired_marker_unclosed", expiresMs: BOOTSTRAP_WINDOW_MS }],
  ["no", 0, { kind: "closed", expiresMs: BOOTSTRAP_WINDOW_MS }],
  [undefined, 0, null],
] as const)("judges a %s marker at %d ms by the creation clock", (marker, nowMs, expected) => {
  expect(bootstrapWindowState({ marker, stackCreatedAtMs: 0, nowMs })).toEqual(expected);
  if (marker === "yes") expect(bootstrapWindowState({ marker, stackCreatedAtMs: undefined, nowMs })).toBeNull();
});

describe("the bootstrap window once it has lapsed", () => {
  it("names the one way an administrator finishes, never a re-run of A02 that answers 'already'", () => {
    const created_ms = Date.UTC(2026, 9, 31, 13, 45);
    const w = bootstrapWindow(
      { params: { GateBootstrap: "yes" }, created_ms },
      created_ms + BOOTSTRAP_WINDOW_MS + 3_600_000,
    );
    expect(w).toEqual({
      open: false,
      issue: {
        code: "GATE_BOOTSTRAP_CLOSED",
        detail:
          "the bootstrap window ended 72 hours after A02 and nothing reopens it; the account administrator removes the stopped install with warden uninstall and starts again from A02",
      },
    });
  });
});

describe("the bootstrap window once it is closed", () => {
  it("says in plain words that a new setup code means a rebuild before the first signature", () => {
    const created_ms = Date.UTC(2026, 10, 3, 10, 0);
    const w = bootstrapWindow({ params: { GateBootstrap: "no" }, created_ms }, created_ms + 3_600_000);
    expect(w.open).toBe(false);
    if (w.open) return;
    expect(w.issue.code).toBe("GATE_BOOTSTRAP_CLOSED");
    expect(w.issue.detail).toContain("the hub's setup code cannot be replaced");
    expect(w.issue.detail).toContain("warden uninstall");
    expect(w.issue.detail).toContain("before the first signature");
  });
});

// ECS hosting: the gate stack makes no access entry, so GateBootstrap moves the head role (its
// recovery grants and its wardensec:gate-bootstrap tag) and the boundary over it; the narrowing admits exactly that.
describe("the narrowing's change set", () => {
  const change = (logical_id: string, resource_type: string, over: Record<string, string> = {}) => ({
    action: "Modify",
    logical_id,
    resource_type,
    replacement: "False",
    ...over,
  });
  const role = change("GateRole", "AWS::IAM::Role");
  const boundary = change("GateBoundary", "AWS::IAM::ManagedPolicy");
  const entry = change("HandsAccessEntry", "AWS::EKS::AccessEntry");

  const sids = ["RecoverBuckets", "RecoverFailedCreateStack", "RecoverFailedCreateNames"];
  const kept = {
    Sid: "OwnLog",
    Effect: "Allow",
    Action: ["logs:PutLogEvents"],
    Resource: "own-log",
    Condition: { StringEquals: { "aws:RequestedRegion": "eu-west-1" } },
  };
  const grants = sids.map((Sid) => ({ Sid, Effect: "Allow", Action: ["s3:DeleteBucket"], Resource: "own-bucket" }));
  function context(statements: unknown[], extra: Record<string, unknown> = {}) {
    return JSON.stringify({
      Properties: {
        RoleName: "Wardensec-Gate",
        PermissionsBoundary: "arn:aws:iam::111122223333:policy/Wardensec-Boundary-Gate",
        AssumeRolePolicyDocument: {
          Statement: [{ Effect: "Allow", Principal: { Service: "lambda.amazonaws.com" }, Action: "sts:AssumeRole" }],
        },
        Policies: [{ PolicyName: "gate", PolicyDocument: { Version: "2012-10-17", Statement: statements } }],
        ...extra,
      },
    });
  }
  it("names each observed ECS close mismatch without suggesting another attempt", () => {
    const proof = bootstrapRoleProof({ ...role, scope: ["Properties"], beforeContext: context([], { Policies: {} }) });
    const cases = [
      [
        narrowingChanges([role], true, proof ?? undefined),
        'Scope ["Tags"]',
        '["Properties"]',
        "Policies to be an array, observed object",
      ],
      [narrowingChanges([role, boundary], true, "policy"), "observed 2", "GateBoundary"],
      [narrowingChanges([{ ...role, replacement: "Conditional" }], true, "policy"), "Replacement False", "Conditional"],
      [narrowingChanges([boundary], true), "Expected GateRole", "GateBoundary", "AWS::IAM::ManagedPolicy"],
    ] as const;
    for (const [issues, ...facts] of cases) {
      const text = issues[0]?.detail;
      for (const fact of facts) expect(text).toContain(fact);
      expect(text).toContain(CLOSE_PROOF_NEXT);
      expect(text).not.toMatch(/access entry/i);
    }
  });
  const before = context([kept, ...grants]);
  const after = context([kept]);
  const check = (to: string, changes = [entry, role], from = before) =>
    narrowingChanges(changes, false, gateRoleReduction(from, to) ?? undefined);
  it("accepts the exact six removals and keeps the EKS access-entry case", () => {
    expect(check(after)).toEqual([]);
    expect(narrowingChanges([entry])).toEqual([]);
    expect(narrowingChanges([role])).toHaveLength(1);
    expect(narrowingChanges([entry, role], false)).toHaveLength(1);
  });
  it("refuses an added action, a different removal or a relaxed condition", () => {
    expect(check(context([{ ...kept, Action: [...kept.Action, "logs:DeleteLogGroup"] }]))).toHaveLength(1);
    expect(check(context([]))).toHaveLength(1);
    expect(check(context([{ ...kept, Condition: {} }]))).toHaveLength(1);
    expect(check(after, [role], context([kept, ...grants.slice(1)]))).toHaveLength(1);
    expect(check(after, [role], context([kept, ...grants, grants[0]]))).toHaveLength(1);
  });
  it("refuses a different role, a trust or boundary change, and an unrelated companion", () => {
    expect(check(after, [change("RetireRole", "AWS::IAM::Role")])).toHaveLength(1);
    for (const extra of [
      { AssumeRolePolicyDocument: { Statement: [] } },
      { PermissionsBoundary: "another" },
      { ManagedPolicyArns: ["another"] },
    ])
      expect(check(context([kept], extra))).toHaveLength(1);
    expect(check(after, [entry, role, boundary])).toHaveLength(1);
    expect(check(after, [role, change("GateFunction", "AWS::Lambda::Function")])).toHaveLength(1);
    expect(check(after, [change("GateRole", "AWS::IAM::Role", { replacement: "True" })])).toHaveLength(1);
  });
  it("allows only the exact bootstrap tag transition with the reduction on both hostings", () => {
    const tag = (Value: string) => ({ Tags: [{ Key: "wardensec:gate-bootstrap", Value }] });
    const proof = gateRoleReduction(context([kept, ...grants], tag("yes")), context([kept], tag("no")));
    expect(proof).toBe("policy-and-bootstrap-tag");
    expect(narrowingChanges([role], true, proof ?? undefined)).toEqual([]);
    expect(narrowingChanges([role], false, proof ?? undefined)).toEqual([]);
    expect(narrowingChanges([role, boundary], true, proof ?? undefined)).toHaveLength(1);
  });
});

it("keeps the shipped GateRole close tag-only for either hosting", () => {
  const template = parseTemplateStrict(readFileSync("infra/cloudformation/wardensec-gate.yaml"));
  const role = (template as { Resources: { GateRole: { Properties: Record<string, unknown> } } }).Resources.GateRole;
  const { Tags, ...properties } = role.Properties;
  expect(Tags).toContainEqual({ Key: "wardensec:gate-bootstrap", Value: { Ref: "GateBootstrap" } });
  expect(JSON.stringify(properties)).not.toMatch(
    /GateBootstrap|RecoverBuckets|RecoverFailedCreateStack|RecoverFailedCreateNames/,
  );
});
