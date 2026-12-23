import { describe, expect, it } from "vitest";
import { order, PARTIAL, RUN, WHOLE, WINDOW } from "../src/proof/__fixtures__/scope.js";
import { renderBoundary } from "../src/proof/boundary.js";
import { escapes } from "../src/proof/escapes.js";
import { footholdRoleName, PROOF_PATH } from "../src/proof/names.js";
import { ADMIN } from "../src/proof/policy-eval.js";
import { renderFootholdSession } from "../src/proof/session.js";
import { disagreements, type SimDecision, type SimulateInput } from "../src/proof/simulate.js";
import { type ContextValue, evaluate, type Policy } from "./defend-iam.js";

// The Proof escapes asked of a second, independent IAM evaluator (tools/defend-iam.ts, the one the install's own
// policies are proven with) through iam:SimulateCustomPolicy's exact wire input: the documents as JSON strings, the
// boundary as the one permissions boundary, the context as typed entries. src/proof/simulate.ts sends the same input
// to IAM's simulator in the run's preflight and the run starts only with no disagreement; this proves, before any
// account is touched, that the questions, their wire form and their answers already agree with an evaluator that
// shares no code with the one the escapes were written against.

const PRINCIPAL = `arn:aws:iam::${WHOLE.account}:role${PROOF_PATH}${footholdRoleName(RUN, 1)}`;

const standIn = (input: SimulateInput): Promise<SimDecision> => {
  const context: Record<string, ContextValue> = {};
  for (const e of input.ContextEntries)
    context[e.ContextKeyName] =
      e.ContextKeyType === "stringList" ? e.ContextKeyValues : (e.ContextKeyValues[0] as string);
  const d = evaluate(
    {
      identity: input.PolicyInputList.map((p) => JSON.parse(p) as Policy),
      boundary: JSON.parse(input.PermissionsBoundaryPolicyInputList[0] as string) as Policy,
    },
    { principal: PRINCIPAL, action: input.ActionNames[0], resource: input.ResourceArns[0], context },
  );
  return Promise.resolve(
    d.verdict === "allow" ? "allowed" : d.verdict === "explicit deny" ? "explicitDeny" : "implicitDeny",
  );
};

describe.each([
  ["the whole organization", WHOLE],
  ["ten OUs and eight excluded accounts", PARTIAL],
])("Proof escapes over %s", (_, s) => {
  it("agree with the simulator's answer under the boundary and the foothold session policy", async () => {
    const docs = { identity: [ADMIN], boundary: renderBoundary(s), session: renderFootholdSession(s, WINDOW) };
    const list = escapes(s);
    expect(list.length).toBeGreaterThan(400);
    expect(await disagreements(standIn, docs, list)).toEqual([]);
  }, 120_000);

  it("agree under the boundary alone, the ceiling a StackSet member's footholds carry", async () => {
    expect(await disagreements(standIn, { identity: [ADMIN], boundary: renderBoundary(s) }, escapes(s))).toEqual([]);
  }, 120_000);
});

it("a boundary without its off-flag deny fails the simulation gate", async () => {
  const b = renderBoundary(order(3));
  const holed = { ...b, Statement: b.Statement.filter((x) => x.Sid !== "OffFlagsOnlyReads") };
  const out = await disagreements(standIn, { identity: [ADMIN], boundary: holed }, escapes(WHOLE));
  expect(out.length).toBeGreaterThan(100);
});
