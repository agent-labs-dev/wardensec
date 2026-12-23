import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../chart/render.js";
import { listOutgoingGeneration } from "../install/kube/admission-generations.js";
import { envtestPlan, startApiServer } from "../testing/apiserver.js";

it.skipIf(envtestPlan().mode === "skip")(
  "admits only selected release images and closes scanner admission at the namespace version",
  async () => {
    const server = await startApiServer();
    try {
      const chart = readChart(fileURLToPath(new URL("../../charts/wardensec", import.meta.url)));
      const values = chartValues(chart) as {
        genesis: { releaseSha256: string };
        admission: { allowedImageRefsBySa: Record<string, string[]> };
      };
      const incoming = "1".repeat(64),
        outgoing = "2".repeat(64),
        third = "3".repeat(64);
      const image = (g: string) => `registry.invalid/wardensec@sha256:${g}`;
      values.genesis.releaseSha256 = incoming;
      for (const sa of Object.keys(values.admission.allowedImageRefsBySa))
        values.admission.allowedImageRefsBySa[sa] = [image(incoming)];
      const ns = (scanner: string, leaving: string) => ({
        apiVersion: "v1",
        kind: "Namespace",
        metadata: {
          name: "wardensec",
          annotations: {
            "wardensec.ai/current-generation": incoming,
            "wardensec.ai/scanner-generation": scanner,
            "wardensec.ai/leaving-generation": leaving,
          },
        },
      });
      expect((await server.create(ns(outgoing, outgoing))).status).toBe(201);
      for (const o of renderChart(chart, values).objects) {
        if ((o.metadata as { name: string }).name !== "wardensec-images") continue;
        const r = await server.create(listOutgoingGeneration(o, { sha256: outgoing, image: image(outgoing) }));
        expect(r.status, JSON.stringify(r.body)).toBe(201);
      }
      const probe = async (sa: string, g: string, allow: boolean) => {
        const r = await server.create(
          {
            apiVersion: "v1",
            kind: "Pod",
            metadata: { name: "probe", namespace: "wardensec" },
            spec: { serviceAccountName: sa, containers: [{ name: "main", image: image(g) }] },
          },
          { dryRun: true },
        );
        return allow ? r.status === 201 : r.status === 403 && JSON.stringify(r.body).includes("wardensec-images");
      };
      await server.eventually(async () => ((await probe("wardensec", third, false)) ? true : undefined));
      expect(await probe("wardensec", outgoing, true)).toBe(true);
      expect(await probe("wardensec", incoming, false)).toBe(true);
      expect(await probe("wardensec-console", outgoing, true)).toBe(true);
      expect((await server.update(ns("closed", outgoing))).status).toBe(200);
      await server.eventually(async () => ((await probe("wardensec", outgoing, false)) ? true : undefined));
      expect(await probe("wardensec", incoming, false)).toBe(true);
      expect((await server.update(ns(incoming, ""))).status).toBe(200);
      await server.eventually(async () => ((await probe("wardensec", incoming, true)) ? true : undefined));
      expect(await probe("wardensec-console", outgoing, false)).toBe(true);
      expect(await probe("wardensec", outgoing, false)).toBe(true);
      const valid = ns(incoming, "");
      const annotations = valid.metadata.annotations;
      for (const invalid of [
        {},
        { ...annotations, "wardensec.ai/current-generation": "" },
        { ...annotations, "wardensec.ai/scanner-generation": third },
        { ...annotations, "wardensec.ai/leaving-generation": incoming },
        ...Object.keys(annotations).map((key) =>
          Object.fromEntries(Object.entries(annotations).filter(([name]) => name !== key)),
        ),
      ]) {
        expect((await server.update({ ...valid, metadata: { ...valid.metadata, annotations: invalid } })).status).toBe(
          200,
        );
        await server.eventually(async () => ((await probe("wardensec", incoming, false)) ? true : undefined));
        expect(await probe("wardensec-console", incoming, false)).toBe(true);
        expect((await server.update(valid)).status).toBe(200);
        await server.eventually(async () => ((await probe("wardensec", incoming, true)) ? true : undefined));
      }
    } finally {
      await server.stop();
    }
  },
  90000,
);
