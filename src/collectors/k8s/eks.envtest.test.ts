import { expect, it } from "vitest";
import { parseUnknown } from "../../json/parse.js";
import { httpsK8sTransport } from "../../run/k8s/eks.js";
import { eksReaderGrant } from "../../setup/eks-reader.js";
import { envtestPlan, type KubeObject, startApiServer } from "../../testing/apiserver.js";
import { policy, SCOPE } from "./__fixtures__/cluster.js";
import { collectK8s, type K8sItem } from "./index.js";

const plan = envtestPlan();
const podPath = "/api/v1/namespaces/default/pods";
const api = "rbac.authorization.k8s.io/v1";

it.skipIf(plan.mode === "skip")(
  `reads a remote cluster with the administrator's exact grant (${plan.reason || "envtest"})`,
  async () => {
    const grant = eksReaderGrant(
      `arn:aws:eks:${SCOPE.region}:${SCOPE.account}:cluster/${SCOPE.cluster}`,
      SCOPE.account,
      "abcd2345",
    );
    const token = "a".repeat(64);
    const server = await startApiServer({ reader: { token, group: grant.group } });
    try {
      const transport = httpsK8sTransport(
        { url: new URL(server.url), ca: server.servingPair().cert },
        async () => token,
        {},
      );
      expect((await transport.get("/api/v1/pods")).status).toBe(403);
      const manifest = parseUnknown(grant.manifest) as { items: KubeObject[] };
      for (const object of manifest.items) expect((await server.create(object)).status).toBe(201);
      expect(
        (
          await server.request("POST", podPath, {
            apiVersion: "v1",
            kind: "Pod",
            metadata: { name: "remote-reader-check" },
            spec: { containers: [{ name: "app", image: "app:1" }] },
          })
        ).status,
      ).toBe(201);

      const as = { user: "envtest-reader", groups: [grant.group] };
      await server.eventually(async () => (await server.can(as, { verb: "list", resource: "pods" })) || undefined);
      expect(await server.can(as, { verb: "list", resource: "secrets" })).toBe(false);
      expect(await server.can(as, { verb: "create", resource: "pods", subresource: "exec" })).toBe(false);
      expect(await server.can(as, { verb: "get", resource: "pods", subresource: "log" })).toBe(false);
      expect(await server.can(as, { verb: "create", resource: "pods" })).toBe(false);
      expect(await server.can(as, { verb: "impersonate", resource: "users" })).toBe(false);
      await expect(transport.get("/api/v1/%73ecrets")).rejects.toThrow("malformed");

      const items: K8sItem[] = [];
      await collectK8s({ transport, policy: policy(), scope: SCOPE, emit: (item) => items.push(item) });
      expect(items.some((item) => item.kind === "k8s.pod" && item.stable_id.includes("remote-reader-check"))).toBe(
        true,
      );
      expect(items.some((item) => item.kind === "k8s.rbac_binding")).toBe(true);

      expect((await server.delete(api, "ClusterRoleBinding", grant.group)).status).toBe(200);
      await server.eventually(async () => !(await server.can(as, { verb: "list", resource: "pods" })) || undefined);
      expect((await transport.get("/api/v1/pods")).status).toBe(403);
    } finally {
      await server.stop();
    }
  },
  120_000,
);
