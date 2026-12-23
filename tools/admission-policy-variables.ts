import type { KubeObject } from "../src/testing/apiserver.js";

// Kubernetes issue 135757: declaring policy variables writes the serving plugin's shared CEL field map.
export function policyVariableIssues(objects: readonly KubeObject[]): string[] {
  return objects.flatMap(({ kind, metadata, spec }) =>
    kind === "ValidatingAdmissionPolicy" && spec && typeof spec === "object" && Object.hasOwn(spec, "variables")
      ? [`ValidatingAdmissionPolicy ${String(metadata?.name)} declares spec.variables`]
      : [],
  );
}
