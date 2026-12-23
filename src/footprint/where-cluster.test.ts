import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { parseTemplate } from "../../tools/cfn.js";
import { readChart } from "../chart/render.js";
import { setupChartObjects } from "../setup/kube-apply.js";
import { CLUSTER_DEPENDENCIES, CLUSTER_OBJECT_ROWS, whereItLives, whereItLivesLines } from "./where.js";

it("names every cluster-wide object and EKS add-on Warden installs, with what each grants or guards", () => {
  const chart = setupChartObjects(readChart("charts/wardensec"), "standard")
    .filter((o) => o.namespace === null)
    .map((o) => `${o.kind} ${o.name}`);
  const clusterTemplate = parseTemplate(readFileSync("infra/cloudformation/wardensec-cluster.yaml", "utf8"));
  const resources = clusterTemplate.Resources as Record<string, { Type: string; Properties?: { AddonName?: string } }>;
  const addons = Object.values(resources)
    .filter((r) => r.Type === "AWS::EKS::Addon")
    .map((r) => `EKS add-on ${r.Properties?.AddonName ?? ""}`);
  expect(addons).toEqual(["EKS add-on eks-pod-identity-agent"]);
  const expected = [...chart, ...addons].sort();
  const rows = CLUSTER_OBJECT_ROWS.flatMap((row) => row.names.map((name) => `${row.kind} ${name}`)).sort();
  expect(rows).toEqual(expected);
  const shared = CLUSTER_OBJECT_ROWS.find(
    (row) => row.names.includes("wardensec-guard-shared") && row.names.length === 1,
  );
  expect(shared?.what).toContain("admits a request it cannot evaluate");
  const gate = CLUSTER_OBJECT_ROWS.find((row) => row.kind === "ClusterRole" && row.names.includes("wardensec-gate"));
  expect(gate?.what).toContain("cluster-wide get on services and discovery.k8s.io endpointslices named kubernetes");
  const podIdentity = CLUSTER_OBJECT_ROWS.find(
    (row) => row.kind === "EKS add-on" && row.names.includes("eks-pod-identity-agent"),
  );
  expect(podIdentity?.what).toContain("added only if the cluster has none");
  expect(CLUSTER_DEPENDENCIES.join("\n")).not.toContain("Pod Identity");
  expect(CLUSTER_DEPENDENCIES.join("\n")).toContain("External Secrets controller (ESO)");
  expect(CLUSTER_DEPENDENCIES.join("\n")).not.toContain("External Secrets Operator");
});

it("puts cluster-wide objects and dependencies in WhereItLives and prints them on EKS only", () => {
  const eksData = whereItLives();
  expect(eksData.cluster_objects).toEqual(CLUSTER_OBJECT_ROWS);
  expect(eksData.cluster_dependencies).toEqual(CLUSTER_DEPENDENCIES);
  const eks = whereItLivesLines(eksData, 400).join("\n");
  expect(eks).toContain("CLUSTER-WIDE OBJECTS");
  expect(eks).toContain(
    "ClusterRoleBinding wardensec-reader  Binds wardensec-reader to ServiceAccount wardensec/wardensec",
  );
  const objectsSection = eks.slice(eks.indexOf("CLUSTER-WIDE OBJECTS"), eks.indexOf("USES, NOT INSTALLED BY WARDEN"));
  const depsSection = eks.slice(eks.indexOf("USES, NOT INSTALLED BY WARDEN"), eks.indexOf("IDENTITIES"));
  expect(objectsSection).toContain("EKS add-on eks-pod-identity-agent");
  expect(objectsSection).toContain("added only if the cluster has none");
  expect(objectsSection).toContain("cluster-wide get on services and discovery.k8s.io endpointslices named kubernetes");
  expect(depsSection).not.toContain("Pod Identity");
  expect(depsSection).toContain("External Secrets controller (ESO)");
  expect(depsSection).not.toContain("External Secrets Operator");
  for (const line of CLUSTER_DEPENDENCIES) expect(eks).toContain(line);
  const ecsData = whereItLives(undefined, "ecs");
  expect(ecsData.cluster_objects).toEqual([]);
  expect(ecsData.cluster_dependencies).toEqual([]);
  const ecs = whereItLivesLines(ecsData, 400).join("\n");
  expect(ecs).not.toContain("CLUSTER-WIDE OBJECTS");
  expect(ecs).not.toContain("USES, NOT INSTALLED BY WARDEN");
});
