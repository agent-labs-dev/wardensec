import { describe, expect, it } from "vitest";
import { WHOLE, WINDOW } from "./__fixtures__/scope.js";
import { renderBoundary } from "./boundary.js";
import { type Escape, escapes, inScope } from "./escapes.js";
import { ADMIN } from "./policy-eval.js";
import { renderFootholdSession } from "./session.js";
import { contextEntries, disagreements, type SimDecision, type SimulateInput, simulate } from "./simulate.js";
import { iamSimulator } from "./simulate-aws.js";

const docs = { identity: [ADMIN], boundary: renderBoundary(WHOLE), session: renderFootholdSession(WHOLE, WINDOW) };

describe("the boundary simulation", () => {
  it("sends IAM the documents and the context as SimulateCustomPolicy takes them", async () => {
    const seen: SimulateInput[] = [];
    const sim = (i: SimulateInput): Promise<SimDecision> => {
      seen.push(i);
      return Promise.resolve("allowed");
    };
    const r = { action: "s3:GetObject", resource: "arn:aws:s3:::b/k", context: inScope(WHOLE) };
    expect(await simulate(sim, docs, r)).toBe("allow");
    // Once with the boundary, once with the session policy as the boundary.
    expect(seen.map((i) => i.PermissionsBoundaryPolicyInputList)).toEqual([
      [JSON.stringify(docs.boundary)],
      [JSON.stringify(docs.session)],
    ]);
    expect(seen[0]?.PolicyInputList).toEqual([JSON.stringify(ADMIN)]);
    expect(seen[0]?.ActionNames).toEqual(["s3:GetObject"]);
    const types = Object.fromEntries((seen[0]?.ContextEntries ?? []).map((e) => [e.ContextKeyName, e.ContextKeyType]));
    expect(types["aws:CurrentTime"]).toBe("date");
    expect(types["aws:TagKeys"]).toBe("stringList");
    expect(types["aws:ResourceOrgPaths"]).toBe("stringList");
    expect(types["aws:ResourceOrgID"]).toBe("string");
  });

  it("refuses a context value of the wrong kind", () => {
    expect(() => contextEntries({ action: "a:b", resource: "*", context: { "aws:TagKeys": "x" } })).toThrow(
      /wrong kind/,
    );
  });

  it("combines two answers as IAM does: a deny in either wins, allowed only when both allow", async () => {
    const r = { action: "s3:GetObject", resource: "*" };
    const seq = (a: SimDecision[]) => {
      let i = 0;
      return async (): Promise<SimDecision> => a[i++] as SimDecision;
    };
    expect(await simulate(seq(["allowed", "explicitDeny"]), docs, r)).toBe("explicit_deny");
    expect(await simulate(seq(["implicitDeny", "allowed"]), docs, r)).toBe("implicit_deny");
    expect(await simulate(seq(["allowed"]), { ...docs, session: null }, r)).toBe("allow");
  });

  it("reports every question where the simulator, the evaluator and the wanted answer part", async () => {
    const list = escapes(WHOLE).slice(0, 80);
    expect(new Set(list.map((e) => e.want))).toEqual(new Set(["allow", "deny"]));
    const yes = async (): Promise<SimDecision> => "allowed";
    const out = await disagreements(yes, docs, list);
    expect(out.map((d) => d.name)).toEqual(list.filter((e) => e.want === "deny").map((e) => e.name));
    expect(
      await disagreements(
        yes,
        docs,
        list.filter((e) => e.want === "allow"),
      ),
    ).toEqual([]);
    // An implicit deny is not enough for a "deny" question: it holds only while the mirrored policy lacks the grant.
    const implicit = async (): Promise<SimDecision> => "implicitDeny";
    const deny: Escape[] = list.filter((e) => e.want === "deny").slice(0, 3);
    expect(await disagreements(implicit, docs, deny)).toHaveLength(3);
  });

  it("calls iam:SimulateCustomPolicy through the runner's client and reads one result", async () => {
    const calls: [string, string][] = [];
    const sim = iamSimulator({
      call: (service, action, _input, output) => {
        calls.push([service, action]);
        return Promise.resolve(output.parse({ EvaluationResults: [{ EvalDecision: "explicitDeny" }] }));
      },
    });
    const r = { action: "s3:GetObject", resource: "*" };
    expect(await simulate(sim, { ...docs, session: null }, r)).toBe("explicit_deny");
    expect(calls).toEqual([["iam", "SimulateCustomPolicy"]]);
  });
});
