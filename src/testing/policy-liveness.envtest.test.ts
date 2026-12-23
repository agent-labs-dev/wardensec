import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../chart/render.js";
import { envtestPlan, startApiServer } from "./apiserver.js";

const plan = envtestPlan();
const duration = process.env.WD_ENVTEST_LONG_SOAK === "1" ? 600_000 : 60_000;
it.skipIf(plan.mode === "skip")(
  `serves admission decisions throughout policy updates${plan.mode === "skip" ? ` [skipped: ${plan.reason}]` : ""}`,
  async () => {
    const chart = readChart(fileURLToPath(new URL("../../charts/wardensec", import.meta.url)));
    const objects = renderChart(chart, chartValues(chart)).objects;
    const policies = objects.filter((o) => o.kind === "ValidatingAdmissionPolicy");
    const bindings = objects.filter((o) => o.kind === "ValidatingAdmissionPolicyBinding");
    expect(policies.length).toBeGreaterThan(0);
    expect(bindings).toHaveLength(policies.length);
    const upgrade = chartValues(chart) as {
      genesis: { releaseSha256: string };
      admission: { allowedImageRefsBySa: Record<string, string[]> };
    };
    upgrade.genesis.releaseSha256 = "9".repeat(64);
    upgrade.admission.allowedImageRefsBySa.wardensec = [`registry.invalid/wardensec@sha256:${"9".repeat(64)}`];
    const upgradedPolicies = renderChart(chart, upgrade).objects.filter((o) => o.kind === "ValidatingAdmissionPolicy");
    for (const policy of [...policies, ...upgradedPolicies]) expect(policy.spec).not.toHaveProperty("variables");
    expect(upgradedPolicies).not.toEqual(policies);
    const server = await startApiServer();
    try {
      for (const obj of [...objects.filter((o) => o.kind === "Namespace"), ...policies, ...bindings]) {
        const answer = await server.create(obj);
        expect(answer.status, JSON.stringify(answer.body)).toBe(201);
      }
      const probe = (manager: boolean) =>
        server.create(
          { apiVersion: "v1", kind: "ConfigMap", metadata: { name: "wardensec-x", namespace: "wardensec" } },
          {
            as: {
              user: manager ? "wardensec-gate" : "someone",
              groups: manager ? ["system:masters", "wardensec-gate"] : ["system:masters"],
            },
            dryRun: true,
          },
        );
      const denied = (r: Awaited<ReturnType<typeof probe>>) =>
        (r.status === 403 || r.status === 422) &&
        /ValidatingAdmissionPolicy 'wardensec-guard' with binding 'wardensec-guard' denied request: Warden policy wardensec-guard: wardensec objects are created and updated only by groups wardensec-gate and wardensec-breakglass/.test(
          JSON.stringify(r.body),
        );
      await server.eventually(async () => {
        const r = await probe(false);
        if (r.status !== 201 && !denied(r)) throw new Error(JSON.stringify(r.body));
        return denied(r) || undefined;
      });
      const deadline = Date.now() + duration;
      let stopped = false;
      const repeat = async (action: (round: number) => Promise<void>) => {
        try {
          for (let round = 0; !stopped && Date.now() < deadline; round++) {
            await action(round);
            await delay(250);
          }
        } catch (err) {
          stopped = true;
          throw err;
        }
      };
      const updates = [policies, bindings].map((group) =>
        repeat(async (round) => {
          const revision = group === policies && round % 2 === 0 ? upgradedPolicies : group;
          for (const obj of revision) {
            const meta = obj.metadata as { annotations?: Record<string, string> };
            const next = {
              ...obj,
              metadata: { ...meta, annotations: { ...meta.annotations, "test.wardensec.ai/revision": String(round) } },
            };
            const answer = await server.update(next);
            expect(answer.status, JSON.stringify(answer.body)).toBe(200);
          }
        }),
      );
      const reads = [true, false].map((manager) =>
        repeat(async () => {
          const answer = await probe(manager);
          expect(manager ? answer.status === 201 : denied(answer), JSON.stringify(answer.body)).toBe(true);
        }),
      );
      for (const worker of await Promise.allSettled([...updates, ...reads])) {
        if (worker.status === "rejected") throw worker.reason;
      }
      expect((await server.request("GET", "/readyz")).status).toBe(200);
    } finally {
      await server.stop();
    }
  },
  duration + 120_000,
);
