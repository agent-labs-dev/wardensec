import { describe, expect, it } from "vitest";
import { PERMISSIVE_STACK_POLICY } from "../awslite/svc/cloudformation.js";
import type { StackRef } from "../install/deploy-window.js";
import { protectFromRefactor, type StackPolicyPort } from "./stack-policy.js";

// CloudFormation refuses to refactor a stack that has a stack policy attached, so every stack the bell deploys carries
// the one permissive policy: set on a settled stack that has none, never on one in progress (left to the next ring),
// never over a policy already there, and a stack that does not exist is skipped. A read or a write that fails is named
// in the outcome and changes nothing else.

const at = (region: string, stack: string): StackRef => ({ region, stack });
const HUB = at("eu-west-1", "wardensec-hub");
const EDGE = at("eu-west-1", "wardensec-edge");
const GATE = at("eu-west-1", "wardensec-gate");
const GLOBAL = at("us-east-1", "wardensec-hub-global");
const CLUSTER = at("ap-southeast-2", "wardensec-defend-cluster-prod");
const key = (r: StackRef) => `${r.region} ${r.stack}`;

/** CloudFormation over named stacks: a status and a policy body each; a key in `fails` refuses that call. */
function world(stacks: Record<string, { status: string; policy?: string }>, fails: Record<string, string> = {}) {
  const policies = new Map<string, string>();
  for (const [k, s] of Object.entries(stacks)) if (s.policy !== undefined) policies.set(k, s.policy);
  const calls: string[] = [];
  const refuse = (call: string, r: StackRef) => {
    calls.push(`${call} ${key(r)}`);
    if (fails[`${call} ${key(r)}`] !== undefined) throw new Error(fails[`${call} ${key(r)}`]);
  };
  const port: StackPolicyPort = {
    status: (r) => {
      refuse("DescribeStacks", r);
      return Promise.resolve(stacks[key(r)]?.status ?? null);
    },
    policy: (r) => {
      refuse("GetStackPolicy", r);
      return Promise.resolve(policies.get(key(r)) ?? null);
    },
    protect: (r) => {
      refuse("SetStackPolicy", r);
      policies.set(key(r), PERMISSIVE_STACK_POLICY);
      return Promise.resolve();
    },
  };
  return { port, policies, calls };
}

describe("the refactoring closure: the bell's stack policy", () => {
  it("is exactly the permissive policy, every update allowed, as JSON with double quotes", () => {
    expect(PERMISSIVE_STACK_POLICY).toBe(
      '{"Statement":[{"Effect":"Allow","Action":"Update:*","Principal":"*","Resource":"*"}]}',
    );
    expect(JSON.parse(PERMISSIVE_STACK_POLICY)).toEqual({
      Statement: [{ Effect: "Allow", Action: "Update:*", Principal: "*", Resource: "*" }],
    });
  });

  it("sets it on each settled stack with none, in each stack's own Region, and leaves a stack with a policy as it is", async () => {
    const w = world({
      [key(HUB)]: { status: "UPDATE_COMPLETE" },
      [key(GLOBAL)]: { status: "CREATE_COMPLETE" },
      [key(CLUSTER)]: { status: "UPDATE_ROLLBACK_COMPLETE" },
      [key(EDGE)]: { status: "UPDATE_COMPLETE", policy: '{"Statement":[]}' },
    });
    const out = await protectFromRefactor(w.port, [HUB, GLOBAL, CLUSTER, EDGE]);
    expect(out).toEqual({ protected: [HUB, GLOBAL, CLUSTER], later: [], failed: [] });
    for (const r of [HUB, GLOBAL, CLUSTER]) expect(w.policies.get(key(r))).toBe(PERMISSIVE_STACK_POLICY);
    expect(w.policies.get(key(EDGE))).toBe('{"Statement":[]}');
    expect(w.calls).not.toContain(`SetStackPolicy ${key(EDGE)}`);
    // Read before written, every time: the policy is never set blind.
    expect(w.calls.indexOf(`GetStackPolicy ${key(HUB)}`)).toBeLessThan(w.calls.indexOf(`SetStackPolicy ${key(HUB)}`));
  });

  it("skips a stack that does not exist, reading nothing more of it", async () => {
    const w = world({ [key(HUB)]: { status: "UPDATE_COMPLETE" } });
    const out = await protectFromRefactor(w.port, [GATE, HUB]);
    expect(out).toEqual({ protected: [HUB], later: [], failed: [] });
    expect(w.calls.filter((c) => c.endsWith(key(GATE)))).toEqual([`DescribeStacks ${key(GATE)}`]);
  });

  it("leaves a stack in progress, or a new stack waiting on its change set, to the next ring", async () => {
    const w = world({
      [key(HUB)]: { status: "UPDATE_IN_PROGRESS" },
      [key(EDGE)]: { status: "UPDATE_ROLLBACK_IN_PROGRESS" },
      [key(GATE)]: { status: "REVIEW_IN_PROGRESS" },
      [key(GLOBAL)]: { status: "UPDATE_COMPLETE" },
    });
    const out = await protectFromRefactor(w.port, [HUB, EDGE, GATE, GLOBAL]);
    expect(out).toEqual({ protected: [GLOBAL], later: [HUB, EDGE, GATE], failed: [] });
    for (const r of [HUB, EDGE, GATE]) {
      expect(w.policies.has(key(r))).toBe(false);
      expect(w.calls.filter((c) => c.endsWith(key(r)))).toEqual([`DescribeStacks ${key(r)}`]);
    }
    // The next ring, once they settled.
    const again = world({
      [key(HUB)]: { status: "UPDATE_COMPLETE" },
      [key(EDGE)]: { status: "UPDATE_ROLLBACK_COMPLETE" },
      [key(GATE)]: { status: "CREATE_COMPLETE" },
    });
    expect((await protectFromRefactor(again.port, [HUB, EDGE, GATE])).protected).toEqual([HUB, EDGE, GATE]);
  });

  it("names a stack whose status or policy it could not read, or whose policy it could not set, and goes on", async () => {
    const w = world(
      {
        [key(HUB)]: { status: "UPDATE_COMPLETE" },
        [key(EDGE)]: { status: "UPDATE_COMPLETE" },
        [key(CLUSTER)]: { status: "UPDATE_COMPLETE" },
        [key(GLOBAL)]: { status: "UPDATE_COMPLETE" },
      },
      {
        [`DescribeStacks ${key(HUB)}`]: "Throttling",
        [`GetStackPolicy ${key(EDGE)}`]: "AccessDenied",
        [`SetStackPolicy ${key(CLUSTER)}`]: "AccessDenied",
      },
    );
    const out = await protectFromRefactor(w.port, [HUB, EDGE, CLUSTER, GLOBAL]);
    expect(out).toEqual({ protected: [GLOBAL], later: [], failed: [HUB, EDGE, CLUSTER] });
    // An unread policy is never overwritten: no write follows a read that failed.
    expect(w.calls).not.toContain(`SetStackPolicy ${key(EDGE)}`);
    expect(w.calls).not.toContain(`GetStackPolicy ${key(HUB)}`);
    for (const r of [HUB, EDGE, CLUSTER]) expect(w.policies.has(key(r))).toBe(false);
  });
});
