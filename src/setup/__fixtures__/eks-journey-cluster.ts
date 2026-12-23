import { readFileSync } from "node:fs";
import { expect } from "vitest";
import { KubeClient, type KubeObject, refOf } from "../../install/kube/client.js";
import type { ApiServer } from "../../testing/apiserver.js";
export async function accessOn(server: ApiServer) {
  const apiGroup = "rbac.authorization.k8s.io";
  // The customer already administers the cluster. Warden identities use only their seeded role bindings.
  const user = "cluster-owner";
  expect(
    (
      await server.create({
        apiVersion: `${apiGroup}/v1`,
        kind: "ClusterRoleBinding",
        metadata: { name: "cluster-owner" },
        roleRef: { apiGroup, kind: "ClusterRole", name: "cluster-admin" },
        subjects: [{ apiGroup, kind: "User", name: user }],
      })
    ).status,
  ).toBe(201);
  const admin = new KubeClient(server.clientOptions({ user }));
  const installer = new KubeClient(server.clientOptions({ user: "installer", groups: ["wardensec-installers"] }));
  expect(
    (
      await server.create({
        apiVersion: "apiextensions.k8s.io/v1",
        kind: "CustomResourceDefinition",
        metadata: { name: "securitygrouppolicies.vpcresources.k8s.aws" },
        spec: {
          group: "vpcresources.k8s.aws",
          scope: "Namespaced",
          names: { kind: "SecurityGroupPolicy", singular: "securitygrouppolicy", plural: "securitygrouppolicies" },
          versions: [
            {
              name: "v1beta1",
              served: true,
              storage: true,
              schema: { openAPIV3Schema: { type: "object", "x-kubernetes-preserve-unknown-fields": true } },
            },
          ],
        },
      })
    ).status,
  ).toBe(201);

  await server.eventually(
    async () =>
      (await admin.servedResources("vpcresources.k8s.aws/v1beta1"))?.includes("securitygrouppolicies") || undefined,
  );

  const accessAdmin = {
    get: admin.get.bind(admin),
    dryRunApply: admin.dryRunApply.bind(admin),
    async createAccessObject(object: KubeObject) {
      const saved = await admin.createAccessObject(object);
      if (saved && object.kind === "Namespace") {
        // The service-account controller creates default before the installer reviews the namespace.
        const result = await server.create(
          { apiVersion: "v1", kind: "ServiceAccount", metadata: { namespace: "wardensec", name: "default" } },
          {
            as: {
              user: "system:serviceaccount:kube-system:service-account-controller",
              groups: ["system:serviceaccounts:kube-system", "system:authenticated"],
            },
          },
        );
        expect(result.status, JSON.stringify(result.body)).toBe(201);
      }
      // Envtest runs no policy status controller. The API server performs admission on every request.
      if (saved && object.kind === "ValidatingAdmissionPolicy") {
        const ref = refOf(saved);
        const path = await server.path(ref.apiVersion, ref.kind, undefined, ref.name);
        expect(
          (
            await server.request(
              "PATCH",
              `${path}/status`,
              {
                status: {
                  observedGeneration: (saved.metadata as { generation: number }).generation,
                  typeChecking: {},
                },
              },
              { patchType: "merge-patch+json" },
            )
          ).status,
        ).toBe(200);
      }
      return saved;
    },
  };
  return { admin, installer, accessAdmin };
}
export async function installClusterPrerequisites(server: ApiServer) {
  const crds = JSON.parse(
    readFileSync(new URL("../../gate/kube/__fixtures__/controller-crds.json", import.meta.url), "utf8"),
  );
  for (const crd of crds) expect((await server.create(crd)).status).toBe(201);
  // The EKS endpoint reconciler publishes the control-plane addresses attested by the EC2 fixture.
  expect(
    (
      await server.create({
        apiVersion: "discovery.k8s.io/v1",
        kind: "EndpointSlice",
        metadata: {
          name: "kubernetes",
          namespace: "default",
          labels: { "kubernetes.io/service-name": "kubernetes" },
        },
        addressType: "IPv4",
        endpoints: [{ addresses: ["10.0.1.10"] }, { addresses: ["10.0.2.10"] }],
      })
    ).status,
  ).toBe(201);
}
