import { expect, it } from "vitest";
import { policyVariableIssues } from "./admission-policy-variables.js";

it("rejects a variables declaration even when empty, only on admission policies", () => {
  const policy = { kind: "ValidatingAdmissionPolicy", metadata: { name: "guard" } };
  for (const variables of [[], [{ name: "label", expression: "object.metadata.name" }]]) {
    expect(policyVariableIssues([{ ...policy, spec: { variables } }])).toEqual([
      "ValidatingAdmissionPolicy guard declares spec.variables",
    ]);
  }
  expect(policyVariableIssues([policy, { kind: "ConfigMap", spec: { variables: [] } }])).toEqual([]);
});
