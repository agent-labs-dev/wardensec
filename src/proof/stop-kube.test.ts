import { describe, expect, it } from "vitest";
import type { HttpRequest, HttpResponse } from "../awslite/http.js";
import { RUN } from "./__fixtures__/anchor-events.js";
import { clearCluster, STOP_KINDS, stopKubeClient, stoppable } from "./stop-kube.js";

// Proof-Stop's in-cluster client over a fake API server: what it lists, what it deletes and in which order. The fake
// answers as the API server does, a label-selected list per kind and a delete per object, and records every request.

interface Item {
  readonly kind: string;
  readonly namespace: string | null;
  readonly name: string;
  readonly run: string;
}

function server(items: Item[]) {
  const seen: HttpRequest[] = [];
  const objects = [...items];
  const kindOf = (path: string): string =>
    path.endsWith("/pods") || path.includes("/pods/")
      ? "Pod"
      : path.endsWith("/serviceaccounts") || path.includes("/serviceaccounts/")
        ? "ServiceAccount"
        : path.includes("clusterrolebindings")
          ? "ClusterRoleBinding"
          : "RoleBinding";
  const transport = (req: HttpRequest): Promise<HttpResponse> => {
    seen.push(req);
    const kind = kindOf(req.path);
    const answer = (status: number, body: unknown): Promise<HttpResponse> =>
      Promise.resolve({ status, headers: {}, body: Buffer.from(JSON.stringify(body)) });
    if (req.method === "GET") {
      const selector = decodeURIComponent(/labelSelector=([^&]*)/.exec(req.queryString)?.[1] ?? "");
      const run = selector.split("=")[1];
      const list = objects
        .filter((o) => o.kind === kind && o.run === run)
        .map((o) => ({
          metadata: {
            name: o.name,
            ...(o.namespace === null ? {} : { namespace: o.namespace }),
            labels: { "wardensec-proof": o.run },
          },
        }));
      return answer(200, { items: list, metadata: {} });
    }
    const name = req.path.split("/").at(-1);
    const at = objects.findIndex((o) => o.kind === kind && o.name === name);
    if (at < 0) return answer(404, {});
    objects.splice(at, 1);
    return answer(200, {});
  };
  return { transport, seen, objects };
}

const ITEMS: Item[] = [
  { kind: "Pod", namespace: "wardensec-proof", name: `wdp-${RUN}-x7`, run: RUN },
  { kind: "ServiceAccount", namespace: "wardensec-proof", name: `foothold-${RUN}-f1`, run: RUN },
  { kind: "RoleBinding", namespace: "payments", name: `wdp-${RUN}-copy-1`, run: RUN },
  { kind: "ClusterRoleBinding", namespace: null, name: `wdp-${RUN}-copy-2`, run: RUN },
  { kind: "Pod", namespace: "wardensec-proof", name: "wdp-zzz999zzz-x7", run: "zzz999zzz" },
];

describe("Proof-Stop inside a cluster", () => {
  it("deletes the run's bindings, pods and ServiceAccounts in that order, pods with no grace period", async () => {
    const s = server(ITEMS);
    const k = stopKubeClient({ transport: s.transport, host: "api.example.test", token: () => Promise.resolve("t") });
    const r = await clearCluster(k, RUN);
    expect(r).toEqual({
      deleted: [
        `RoleBinding payments/wdp-${RUN}-copy-1`,
        `ClusterRoleBinding wdp-${RUN}-copy-2`,
        `Pod wardensec-proof/wdp-${RUN}-x7`,
        `ServiceAccount wardensec-proof/foothold-${RUN}-f1`,
      ],
      refused: [],
    });
    expect(s.objects.map((o) => o.name)).toEqual(["wdp-zzz999zzz-x7"]);
    const deletes = s.seen.filter((q) => q.method === "DELETE");
    expect(deletes.map((q) => q.path)).toEqual([
      `/apis/rbac.authorization.k8s.io/v1/namespaces/payments/rolebindings/wdp-${RUN}-copy-1`,
      `/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/wdp-${RUN}-copy-2`,
      `/api/v1/namespaces/wardensec-proof/pods/wdp-${RUN}-x7`,
      `/api/v1/namespaces/wardensec-proof/serviceaccounts/foothold-${RUN}-f1`,
    ]);
    expect(JSON.parse(deletes[2]?.body.toString() ?? "{}")).toMatchObject({ gracePeriodSeconds: 0 });
    for (const q of s.seen) expect(q.headers.authorization).toBe("Bearer t");
    const lists = s.seen.filter((q) => q.method === "GET").map((q) => q.queryString);
    expect(lists).toHaveLength(STOP_KINDS.length);
    for (const q of lists) expect(q).toContain(`labelSelector=${encodeURIComponent(`wardensec-proof=${RUN}`)}`);
    // A second call finds nothing of the run's and deletes nothing.
    expect(await clearCluster(k, RUN)).toEqual({ deleted: [], refused: [] });
  });

  it("deletes only what the operator's admission would: the run's label, and its name outside the proof namespaces", () => {
    const o = (kind: (typeof STOP_KINDS)[number], namespace: string | null, name: string, run = RUN) => ({
      kind,
      namespace,
      name,
      run,
    });
    expect(stoppable(o("Pod", "wardensec-proof", "anything"), RUN)).toBe(true);
    expect(stoppable(o("Pod", "default", `wdp-${RUN}-x1`), RUN)).toBe(false);
    expect(stoppable(o("ServiceAccount", "kube-system", `foothold-${RUN}-f1`), RUN)).toBe(false);
    expect(stoppable(o("RoleBinding", "kube-system", "admin-binding"), RUN)).toBe(false);
    expect(stoppable(o("RoleBinding", "kube-system", `wdp-${RUN}-copy-1`), RUN)).toBe(true);
    expect(stoppable(o("ClusterRoleBinding", null, "cluster-admin"), RUN)).toBe(false);
    expect(stoppable(o("Pod", "wardensec-proof", `wdp-${RUN}-x1`, "zzz999zzz"), RUN)).toBe(false);
  });

  it("names what the API server refused instead of reading it as done", async () => {
    const k = stopKubeClient({
      transport: () => Promise.resolve({ status: 403, headers: {}, body: Buffer.from("{}") }),
      host: "api.example.test",
      token: () => Promise.resolve("t"),
    });
    await expect(clearCluster(k, RUN)).rejects.toThrow(/listing RoleBinding answered 403/);
  });
});
