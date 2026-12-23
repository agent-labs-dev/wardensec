import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../chart/render.js";
import { listOutgoingGeneration } from "../install/kube/admission-generations.js";
import { envtestPlan, startApiServer } from "../testing/apiserver.js";

it.skipIf(envtestPlan().mode === "skip")(
  "confines namespace selection and preserves restricted pod admission",
  async () => {
    const server = await startApiServer();
    try {
      const chart = readChart(fileURLToPath(new URL("../../charts/wardensec", import.meta.url)));
      const incoming = "1".repeat(64),
        outgoing = "2".repeat(64);
      const values = chartValues(chart) as { genesis: { releaseSha256: string } };
      values.genesis.releaseSha256 = incoming;
      const objects = renderChart(chart, values).objects;
      const namespace = objects.find((o) => o.kind === "Namespace") as {
        apiVersion: string;
        kind: string;
        metadata: {
          name: string;
          labels: Record<string, string>;
          annotations: Record<string, string>;
          finalizers?: string[];
        };
      };
      const initial = { ...namespace, metadata: { name: namespace.metadata.name, labels: namespace.metadata.labels } };
      expect((await server.create(initial)).status).toBe(201);
      for (const obj of objects.filter((o) =>
        ["wardensec-gate", "wardensec-breakglass", "wardensec-namespace"].includes(
          (o.metadata as { name: string }).name,
        ),
      )) {
        const res = await server.create(
          listOutgoingGeneration(obj, { sha256: outgoing, image: `registry.invalid/warden@sha256:${outgoing}` }),
        );
        expect(res.status, JSON.stringify(res.body)).toBe(201);
      }
      for (const workload of objects.filter((o) => o.kind === "Deployment" || o.kind === "CronJob")) {
        const spec = workload.spec as {
          template?: { spec: Record<string, unknown> };
          jobTemplate?: { spec: { template: { spec: Record<string, unknown> } } };
        };
        const name = (workload.metadata as { name: string }).name;
        const template = spec.template ?? spec.jobTemplate?.spec.template;
        expect(template, name).toBeDefined();
        const admitted = await server.create(
          {
            apiVersion: "v1",
            kind: "Pod",
            metadata: { name: "proof-" + name, namespace: "wardensec" },
            spec: template?.spec,
          },
          { dryRun: true },
        );
        expect(admitted.status, name + " " + JSON.stringify(admitted.body)).toBe(201);
      }
      const pod = async () => {
        const r = await server.create(
          {
            apiVersion: "v1",
            kind: "Pod",
            metadata: { name: "restricted-probe", namespace: "wardensec" },
            spec: {
              containers: [{ name: "main", image: "registry.invalid/test", securityContext: { privileged: true } }],
            },
          },
          { dryRun: true },
        );
        expect(r.status).toBe(403);
        expect(JSON.stringify(r.body)).toContain("PodSecurity");
      };
      await pod();
      for (const group of ["wardensec-gate", "wardensec-breakglass"]) {
        const as = { user: "test-identity", groups: [group] };
        const select = structuredClone(namespace);
        select.metadata.annotations["wardensec.ai/current-generation"] = outgoing;
        select.metadata.annotations["wardensec.ai/scanner-generation"] = outgoing;
        const changes = [
          (n: typeof select) => {
            n.metadata.labels["pod-security.kubernetes.io/enforce"] = "baseline";
          },
          (n: typeof select) => {
            n.metadata.labels.extra = "x";
          },
          (n: typeof select) => {
            delete n.metadata.labels["wardensec.ai/install-id"];
          },
          (n: typeof select) => {
            n.metadata.annotations["wardensec.ai/scanner-generation"] = "unknown";
          },
          (n: typeof select) => {
            n.metadata.annotations["example.invalid/extra"] = "x";
          },
          (n: typeof select) => {
            delete n.metadata.annotations["wardensec.ai/leaving-generation"];
          },
          (n: typeof select) => {
            n.metadata.annotations["wardensec.ai/scanner-generation"] = incoming;
          },
          (n: typeof select) => {
            n.metadata.annotations["wardensec.ai/Scanner-generation"] = outgoing;
          },
          (n: typeof select) => {
            n.metadata.labels["customer.invalid/current-generation"] = "other";
          },
          (n: typeof select) => {
            Object.assign(n.metadata, {
              ownerReferences: [
                { apiVersion: "v1", kind: "Namespace", name: "fixture", uid: "7e29b790-a0d2-4711-a009-37ca7038bea8" },
              ],
            });
          },
          (n: typeof select) => {
            n.metadata.finalizers = ["example.invalid/keep"];
          },
        ];
        const ready = structuredClone(select);
        ready.metadata.labels["fixture.invalid/ready"] = "probe";
        await server.eventually(async () => {
          const res = await server.update(ready, { as, dryRun: true });
          return res.status === 403 && JSON.stringify(res.body).includes("wardensec-namespace") ? true : undefined;
        });
        for (const [index, change] of changes.entries()) {
          const changed = structuredClone(select);
          change(changed);
          const res = await server.update(changed, { as, dryRun: true });
          expect(res.status, index + " " + JSON.stringify(res.body)).toBe(403);
          expect(JSON.stringify(res.body)).toContain("wardensec-namespace");
        }
        const res = await server.update(select, { as });
        expect(res.status, JSON.stringify(res.body)).toBe(200);
        const key = "wardensec.ai/scanner-generation";
        for (const patchType of [
          "merge-patch+json",
          "json-patch+json",
          "strategic-merge-patch+json",
          "apply-patch+yaml",
        ] as const) {
          for (const [selection, expected] of [
            ["closed", 200],
            ["unlisted", 403],
          ] as const) {
            const patch =
              patchType === "json-patch+json"
                ? [{ op: "replace", path: "/metadata/annotations/wardensec.ai~1scanner-generation", value: selection }]
                : {
                    apiVersion: "v1",
                    kind: "Namespace",
                    metadata: { name: "wardensec", annotations: { [key]: selection } },
                  };
            const query = patchType === "apply-patch+yaml" ? "?fieldManager=selection-conformance&force=true" : "";
            const result = await server.request("PATCH", "/api/v1/namespaces/wardensec" + query, patch, {
              as,
              dryRun: true,
              patchType,
            });
            expect(result.status, patchType + " " + JSON.stringify(result.body)).toBe(expected);
            if (expected === 403) expect(JSON.stringify(result.body)).toContain("wardensec-namespace");
          }
        }
        await pod();
        expect((await server.update(namespace, { as })).status).toBe(200);
      }
      const customer = structuredClone(namespace);
      customer.metadata.labels["example.invalid/owner"] = "customer";
      expect((await server.update(customer, { dryRun: true })).status).toBe(200);
    } finally {
      await server.stop();
    }
  },
  90000,
);
