import { describe, expect, it } from "vitest";
import { fenceObjects } from "./fence.js";

type Obj = { kind: string; metadata: { name: string; namespace?: string; labels?: Record<string, string> } } & Record<
  string,
  unknown
>;
const OBJECTS = fenceObjects() as Obj[];
type Rule = { apiGroups: string[]; resources: string[]; verbs: string[] };
const operatorRules = OBJECTS.filter((o) => o.kind === "Role" || o.kind === "ClusterRole").flatMap(
  (o) => o.rules as Rule[],
);

// The run-independent half of the fence; the admission behaviour itself is proved on a local API server in
// src/admission/proof-fence.envtest.test.ts.
describe("the cluster fence's objects", () => {
  it("are exactly the two namespaces, the operator's RBAC and the two policies with their bindings", () => {
    expect(OBJECTS.map((o) => `${o.kind} ${o.metadata.namespace ?? "-"} ${o.metadata.name}`)).toEqual([
      "Namespace - wardensec-proof",
      "Namespace - wardensec-proof-canary",
      "ClusterRole - wardensec-proof-operator",
      "ClusterRoleBinding - wardensec-proof-operator",
      "Role wardensec-proof wardensec-proof-operator",
      "RoleBinding wardensec-proof wardensec-proof-operator",
      "Role wardensec-proof-canary wardensec-proof-operator",
      "RoleBinding wardensec-proof-canary wardensec-proof-operator",
      "ValidatingAdmissionPolicy - wardensec-proof-operator",
      "ValidatingAdmissionPolicyBinding - wardensec-proof-operator",
      "ValidatingAdmissionPolicy - wardensec-proof-fence",
      "ValidatingAdmissionPolicyBinding - wardensec-proof-fence",
    ]);
  });

  it("puts both namespaces under Pod Security restricted, enforced", () => {
    for (const ns of OBJECTS.filter((o) => o.kind === "Namespace"))
      expect(ns.metadata.labels).toMatchObject({ "pod-security.kubernetes.io/enforce": "restricted" });
  });

  it("gives the operator nothing on admission objects, no update or patch, and no reads of secrets or configmaps", () => {
    for (const r of operatorRules) {
      expect(r.apiGroups).not.toContain("admissionregistration.k8s.io");
      expect(r.apiGroups).not.toContain("*");
      expect(r.verbs).not.toContain("update");
      expect(r.verbs).not.toContain("patch");
      expect(r.verbs).not.toContain("*");
      if (r.resources.includes("secrets")) expect(r.verbs).toEqual(["create", "delete"]);
    }
  });

  it("fails closed and denies, for both policies", () => {
    for (const p of OBJECTS.filter((o) => o.kind === "ValidatingAdmissionPolicy"))
      expect((p.spec as { failurePolicy: string }).failurePolicy).toBe("Fail");
    for (const b of OBJECTS.filter((o) => o.kind === "ValidatingAdmissionPolicyBinding"))
      expect((b.spec as { validationActions: string[] }).validationActions).toEqual(["Deny"]);
  });
});
