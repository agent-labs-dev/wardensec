// Test fixture: the in-memory cluster (apiserver-defaults.ts FakeCluster) behind the HTTP requests the hands' client
// (src/install/kube/client.ts) makes, so a suite can run the gate's real handler, hands and all, against it: GET of an
// object, GET of a collection, server-side apply (dry run or not) and the API server's own EndpointSlice. `onApply`
// lets a suite play a controller (a Deployment's rollout status).

import type { HttpRequest, HttpResponse, Transport } from "../../../awslite/http.js";
import { KUBE_KINDS, type KubeKind, refOf } from "../../../install/kube/address.js";
import type { KubeObject, KubeRef } from "../../../install/kube/client.js";
import type { FakeCluster } from "./apiserver-defaults.js";

type O = Record<string, unknown>;
const SLICE = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes";

const reply = (status: number, body: unknown): HttpResponse => ({
  status,
  headers: { "content-type": "application/json" },
  body: Buffer.from(JSON.stringify(body), "utf8"),
});
const status = (code: number, reason: string, message: string, details: O = {}) =>
  reply(code, { kind: "Status", apiVersion: "v1", status: "Failure", reason, message, code, details });

/** The kind, namespace and name a path names, or null for any path the hands' client never asks. */
function parse(path: string): { kind: KubeKind; namespace: string | null; name: string | null } | null {
  for (const [kind, spec] of Object.entries(KUBE_KINDS) as [KubeKind, (typeof KUBE_KINDS)[KubeKind]][]) {
    const root = spec.apiVersion.includes("/") ? `/apis/${spec.apiVersion}` : `/api/${spec.apiVersion}`;
    const re = spec.namespaced
      ? new RegExp(`^${root}/namespaces/([a-z0-9-]+)/${spec.plural}(?:/([a-z0-9.-]+))?$`)
      : new RegExp(`^${root}/${spec.plural}(?:/([a-z0-9.-]+))?$`);
    const m = re.exec(path);
    if (m === null) continue;
    return spec.namespaced
      ? { kind, namespace: m[1] as string, name: m[2] ?? null }
      : { kind, namespace: null, name: m[1] ?? null };
  }
  return null;
}

export function apiServerTransport(cluster: FakeCluster, onApply?: (o: KubeObject) => void): Transport {
  return async (req: HttpRequest) => {
    if (req.method === "GET" && req.path === SLICE) {
      const s = await cluster.apiServerSlice();
      return s === null ? status(404, "NotFound", "not found") : reply(200, s);
    }
    const p = parse(req.path);
    if (p === null) return status(404, "NotFound", "no such path");
    const spec = KUBE_KINDS[p.kind];
    if (req.method === "GET" && p.name === null) {
      const items = (await cluster.list(p.kind, p.namespace ?? "")).map((x) => ({
        metadata: { name: x.name, managedFields: x.managers.map((m) => ({ manager: m })) },
      }));
      return reply(200, { kind: `${p.kind}List`, apiVersion: spec.apiVersion, metadata: {}, items });
    }
    if (req.method === "POST" && p.name === null) {
      const obj = JSON.parse(req.body.toString("utf8")) as KubeObject;
      const ref = refOf(obj);
      if (ref.kind !== p.kind || ref.namespace !== p.namespace) return status(400, "BadRequest", "wrong collection");
      const dry = /(?:^|&)dryRun=All(?:&|$)/.test(req.queryString ?? "");
      const out = dry ? await cluster.dryRunApply(obj, "create") : await cluster.create(obj);
      if (!out.ok) {
        const details = out.why === "namespace_missing" ? { kind: "namespaces", name: p.namespace } : undefined;
        return status(out.status, out.reason, out.fenced, details);
      }
      if (!dry) onApply?.(out.object);
      return reply(201, out.object);
    }
    if (p.name === null) return status(405, "MethodNotAllowed", "no");
    const ref: KubeRef = { apiVersion: spec.apiVersion, kind: p.kind, namespace: p.namespace, name: p.name };
    if (req.method === "GET") {
      const o = await cluster.get(ref);
      return o === null ? status(404, "NotFound", "not found") : reply(200, o);
    }
    if (req.method === "PATCH" && req.headers["content-type"] === "application/json-patch+json") {
      const patch = JSON.parse(req.body.toString("utf8")) as { value: unknown }[];
      const result = await cluster.handoff(
        ref,
        String(patch[0]?.value),
        String(patch[1]?.value),
        patch[2]?.value as unknown[],
      );
      const live = await cluster.get(ref);
      return result === "owned" && live ? reply(200, live) : status(409, "Conflict", "version changed");
    }
    if (req.method === "PATCH") {
      const obj = JSON.parse(req.body.toString("utf8")) as KubeObject;
      const dry = /(?:^|&)dryRun=All(?:&|$)/.test(req.queryString ?? "");
      const out = dry ? await cluster.dryRunApply(obj) : await cluster.apply(obj);
      if (out.ok) {
        if (!dry) onApply?.(out.object);
        return reply(200, out.object);
      }
      if (out.why === "namespace_missing") {
        return status(404, "NotFound", out.fenced, { kind: "namespaces", name: p.namespace });
      }
      return status(out.why === "conflict" ? 409 : out.status, out.reason, out.fenced);
    }
    return status(405, "MethodNotAllowed", "no");
  };
}
