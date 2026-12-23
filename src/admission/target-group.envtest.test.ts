import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../chart/render.js";
import { consoleTargetPrefix } from "../model/console-target.js";
import { envtestPlan, startApiServer } from "../testing/apiserver.js";

it.skipIf(envtestPlan().mode === "skip")(
  "admits only the allocated target inside the administrator's reviewed prefix",
  async () => {
    const server = await startApiServer();
    try {
      const chart = readChart(fileURLToPath(new URL("../../charts/wardensec", import.meta.url)));
      const values = chartValues(chart) as { console: { loadBalancer: { targetGroupArnPrefix: string } } };
      const prefix = consoleTargetPrefix("aws", "eu-central-1", "111122223333", "abcdefgh");
      values.console.loadBalancer.targetGroupArnPrefix = prefix;
      const arn = prefix + "0123456789abcdef",
        foreign = arn.replace("abcdefgh", "ijklmnop");
      const ns = (value?: string) => ({
        apiVersion: "v1",
        kind: "Namespace",
        metadata: {
          name: "wardensec",
          ...(value === undefined ? {} : { annotations: { "wardensec.ai/console-target-arn": value } }),
        },
      });
      expect((await server.create(ns())).status).toBe(201);
      const crd = {
        apiVersion: "apiextensions.k8s.io/v1",
        kind: "CustomResourceDefinition",
        metadata: { name: "targetgroupbindings.elbv2.k8s.aws" },
        spec: {
          group: "elbv2.k8s.aws",
          scope: "Namespaced",
          names: { plural: "targetgroupbindings", singular: "targetgroupbinding", kind: "TargetGroupBinding" },
          versions: [
            {
              name: "v1beta1",
              served: true,
              storage: true,
              schema: {
                openAPIV3Schema: {
                  type: "object",
                  properties: { spec: { type: "object", "x-kubernetes-preserve-unknown-fields": true } },
                },
              },
            },
          ],
        },
      };
      expect((await server.create(crd)).status).toBe(201);
      await server.eventually(async () =>
        (await server.request("GET", "/apis/elbv2.k8s.aws/v1beta1")).status === 200 ? true : undefined,
      );
      for (const obj of renderChart(chart, values).objects) {
        if ((obj.metadata as { name: string }).name !== "wardensec-guard") continue;
        const result = await server.create(obj);
        expect(result.status, JSON.stringify(result.body)).toBe(201);
      }
      const probe = async (targetGroupARN: string, allow: boolean) => {
        const res = await server.create(
          {
            apiVersion: "elbv2.k8s.aws/v1beta1",
            kind: "TargetGroupBinding",
            metadata: { name: "wardensec-console", namespace: "wardensec" },
            spec: { targetGroupARN, serviceRef: { name: "wardensec-console", port: 8080 }, targetType: "ip" },
          },
          { as: { user: "fixture", groups: ["wardensec-gate", "system:masters"] }, dryRun: true },
        );
        return allow
          ? res.status === 201
          : res.status >= 400 && JSON.stringify(res.body).includes("a Warden target group is bound only");
      };
      await server.eventually(async () => ((await probe(arn, false)) ? true : undefined));
      for (const value of [arn, foreign, prefix + "ABCDEF0123456789", prefix + "0123456789abcdef/extra"]) {
        expect((await server.update(ns(value))).status).toBe(200);
        await server.eventually(async () => ((await probe(value, value === arn)) ? true : undefined));
        expect(await probe(foreign, false)).toBe(true);
      }
    } finally {
      await server.stop();
    }
  },
  90000,
);
