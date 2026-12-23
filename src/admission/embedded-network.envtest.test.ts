import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { parseAllDocuments } from "yaml";
import { packChart } from "../../tools/release/chart-pack.js";
import { KubeClient, type KubeObject, refOf } from "../install/kube/client.js";
import { eksAccessManifest } from "../setup/eks-access.js";
import { envtestPlan, startApiServer } from "../testing/apiserver.js";

const plan = envtestPlan();
it.skipIf(plan.mode === "skip")(
  "the administrator seeds the exact console pod group and the installer only gets it",
  async () => {
    const server = await startApiServer();
    try {
      const chart = fileURLToPath(new URL("../../charts/wardensec", import.meta.url));
      const { tgz, tgzSha256 } = packChart(chart, 1);
      const groupIds = ["sg-00000000000000001", "sg-00000000000000002"] as const;
      const rendered = eksAccessManifest(
        tgz,
        tgzSha256,
        "abcdefgh",
        "1.32",
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        groupIds,
      );
      const seed = parseAllDocuments(rendered).map((doc) => doc.toJS() as KubeObject);
      const same = (kind: string, name: string) => {
        const object = seed.find((candidate) => candidate.kind === kind && refOf(candidate).name === name);
        if (!object) throw new Error(`Missing ${kind} ${name}`);
        return object;
      };
      const admin = new KubeClient(server.clientOptions({ user: "administrator", groups: ["system:masters"] }));
      const policy = same("SecurityGroupPolicy", "wardensec-console");
      const ref = refOf(policy);
      expect(policy.spec).toEqual({
        podSelector: { matchLabels: { app: "wardensec-console", "wardensec.ai/install-id": "abcdefgh" } },
        securityGroups: { groupIds },
      });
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
      expect(await admin.createAccessObject(same("Namespace", "wardensec"))).not.toBeNull();
      // The chart's installer-read Role stays as the gate renders it; the pod group's read is the manifest's own Role.
      expect(same("Role", "installer-read").rules).not.toContainEqual(
        expect.objectContaining({ apiGroups: ["vpcresources.k8s.aws"] }),
      );
      expect(await admin.createAccessObject(same("Role", "installer-read"))).not.toBeNull();
      expect(await admin.createAccessObject(same("RoleBinding", "installer-read"))).not.toBeNull();
      expect(await admin.createAccessObject(same("Role", "installer-network"))).not.toBeNull();
      expect(await admin.createAccessObject(same("RoleBinding", "installer-network"))).not.toBeNull();
      await server.eventually(async () =>
        (await admin.servedResources(ref.apiVersion))?.includes("securitygrouppolicies") ? true : undefined,
      );
      expect(await admin.createAccessObject(policy)).not.toBeNull();
      const who = { user: "installer", groups: ["wardensec-installers"] };
      expect(await new KubeClient(server.clientOptions(who)).get(ref)).toMatchObject(policy);
      for (const verb of ["get", "list", "create", "update", "patch", "delete"]) {
        expect(
          await server.can(who, {
            verb,
            group: "vpcresources.k8s.aws",
            resource: "securitygrouppolicies",
            namespace: "wardensec",
            name: ref.name,
          }),
        ).toBe(verb === "get");
        expect(
          await server.can(who, {
            verb,
            group: "vpcresources.k8s.aws",
            resource: "securitygrouppolicies",
            namespace: "kube-system",
            name: ref.name,
          }),
        ).toBe(false);
      }
    } finally {
      await server.stop();
    }
  },
  120_000,
);
