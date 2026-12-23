import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { parseAllDocuments } from "yaml";
import { packChart } from "../../tools/release/chart-pack.js";
import { KEPT_IN_CLUSTER_COMMANDS } from "../footprint/uninstall-words.js";
import { KUBE_KINDS, type KubeKind, type KubeObject, objectPath, refOf } from "../install/kube/address.js";
import { eksAccessManifest } from "../setup/eks-access.js";
import { envtestPlan, type KubeResponse, startApiServer } from "../testing/apiserver.js";

// The kubectl commands an uninstall prints for what the cluster keeps, run in the printed order by a cluster
// administrator against the administrator's own access manifest on a real API server. The uninstall ends group
// wardensec-retire's access, so no command may depend on it.

const SHARED = "ValidatingAdmissionPolicy 'wardensec-guard-shared'";
const ok = (r: KubeResponse) => r.status === 200 || r.status === 202;
const said = (r: KubeResponse) => `${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;

/** The API path of each object a printed `kubectl delete` names. */
function deletes(command: string): string[] {
  const [, namespace, named] = /^kubectl (?:-n (\S+) )?delete (.+)$/.exec(command) ?? [];
  if (named === undefined) throw new Error(`Unreadable command: ${command}`);
  const words = named.startsWith("namespace ") ? [named.replace(" ", "/")] : named.split(" ");
  return words.map((word) => {
    const [type, name] = word.split("/");
    const kind = (Object.keys(KUBE_KINDS) as KubeKind[]).find((k) => k.toLowerCase() === type);
    if (kind === undefined || name === undefined) throw new Error(`Unreadable object: ${word}`);
    return objectPath({ apiVersion: KUBE_KINDS[kind].apiVersion, kind, namespace: namespace ?? null, name });
  });
}

it.skipIf(envtestPlan().mode === "skip")(
  "every printed kubectl delete works for a cluster administrator, and the guard holds until its own command",
  async () => {
    const server = await startApiServer();
    try {
      const admin = { user: "cluster-administrator", groups: ["cluster-administrators"] };
      const bound = await server.create({
        apiVersion: "rbac.authorization.k8s.io/v1",
        kind: "ClusterRoleBinding",
        metadata: { name: "cluster-administrators" },
        roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "cluster-admin" },
        subjects: [{ apiGroup: "rbac.authorization.k8s.io", kind: "Group", name: "cluster-administrators" }],
      });
      expect(bound.status, said(bound)).toBe(201);
      const chart = packChart(fileURLToPath(new URL("../../charts/wardensec", import.meta.url)), 1);
      const image = `registry.invalid/wardensec@sha256:${"0".repeat(64)}`;
      for (const doc of parseAllDocuments(eksAccessManifest(chart.tgz, chart.tgzSha256, "abcd2345", "1.32", image))) {
        const object = doc.toJS() as KubeObject;
        const created = await server.create(object, { as: admin });
        expect(created.status, `${refOf(object).name} ${said(created)}`).toBe(201);
      }
      const C = KEPT_IN_CLUSTER_COMMANDS;
      const remove = (path: string, query = "") => server.request("DELETE", path + query, undefined, { as: admin });
      const grants = deletes(C.delete_cluster_grants);
      expect(grants).toHaveLength(2);

      // While the guard is bound, the administrator's own cluster-admin rights do not delete the grants.
      for (const path of grants)
        await server.eventually(async () => {
          const refused = await remove(path, "?dryRun=All");
          return !ok(refused) && JSON.stringify(refused.body).includes(SHARED) ? true : undefined;
        });

      for (const path of deletes(C.delete_shared_guard)) {
        const removed = await remove(path);
        expect(ok(removed), said(removed)).toBe(true);
      }
      // The printed advice: the API server can still refuse for a few seconds, and a repeat then works.
      for (const path of grants)
        await server.eventually(async () => {
          const answer = await remove(path);
          if (ok(answer)) return true;
          expect(JSON.stringify(answer.body), said(answer)).toContain(SHARED);
          return undefined;
        });

      for (const command of [C.delete_namespaced(["role/retire", "rolebinding/retire"]), C.delete_namespace])
        for (const path of deletes(command)) {
          const removed = await remove(path);
          expect(ok(removed), `${command}: ${said(removed)}`).toBe(true);
        }
      for (const path of grants) expect((await server.request("GET", path)).status).toBe(404);
    } finally {
      await server.stop();
    }
  },
  120_000,
);
