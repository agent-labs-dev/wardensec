import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseAllDocuments } from "yaml";
import type { HttpRequest } from "../../awslite/http.js";
import { chartValues, readChart, renderChart } from "../../chart/render.js";
import { KUBE_KINDS } from "../../install/kube/address.js";
import { KubeDeleter } from "./kube.js";

// The retire function reaches the cluster as group wardensec-retire, and only the chart's Role retire and ClusterRole
// wardensec-retire grant it anything. This fake API server answers 403 to any list those roles do not grant, so the
// namespace discovery is held to the rights the chart actually renders.

type Rule = { apiGroups: string[]; resources: string[]; verbs: string[]; resourceNames?: string[] };
type Obj = { kind: string; metadata: { name: string; namespace?: string }; rules?: Rule[] };

const CHART = readChart(join(fileURLToPath(new URL("../../..", import.meta.url)), "charts", "wardensec"));
const RBAC = parseAllDocuments(renderChart(CHART, chartValues(CHART)).files.get("rbac.yaml") ?? "")
  .map((d) => d.toJS() as Obj | null)
  .filter((o): o is Obj => o !== null);
const RETIRE_RULES = RBAC.filter(
  (o) =>
    (o.kind === "Role" && o.metadata.name === "retire") ||
    (o.kind === "ClusterRole" && o.metadata.name === "wardensec-retire"),
).flatMap((o) => o.rules ?? []);

const lists = (group: string, plural: string) =>
  RETIRE_RULES.some(
    (r) =>
      r.apiGroups.includes(group) &&
      r.resources.includes(plural) &&
      r.verbs.includes("list") &&
      (r.resourceNames ?? []).length === 0,
  );

const groupOf = (apiVersion: string) => (apiVersion.includes("/") ? apiVersion.split("/")[0] : "");

/** Every served namespaced kind of the chart, the EKS pod security group kind included, and the built-in dependants. */
function served() {
  const byVersion = new Map<string, { name: string; kind: string; namespaced: boolean; verbs: string[] }[]>();
  const add = (apiVersion: string, name: string, kind: string) => {
    const resources = byVersion.get(apiVersion) ?? [];
    if (!resources.some((r) => r.name === name))
      resources.push({ name, kind, namespaced: true, verbs: ["get", "list", "delete"] });
    byVersion.set(apiVersion, resources);
  };
  for (const [kind, spec] of Object.entries(KUBE_KINDS)) if (spec.namespaced) add(spec.apiVersion, spec.plural, kind);
  add("apps/v1", "replicasets", "ReplicaSet");
  add("v1", "pods", "Pod");
  add("batch/v1", "jobs", "Job");
  return byVersion;
}

function apiServer() {
  const byVersion = served();
  const forbidden: string[] = [];
  const transport = async (req: HttpRequest) => {
    await Promise.resolve();
    const reply = (status: number, body: unknown) => ({ status, headers: {}, body: Buffer.from(JSON.stringify(body)) });
    if (req.path === "/apis") {
      const groups = [...byVersion.keys()]
        .filter((v) => v.includes("/"))
        .map((groupVersion) => ({
          name: groupOf(groupVersion),
          versions: [{ groupVersion, version: groupVersion.split("/")[1] }],
        }));
      return reply(200, { groups });
    }
    const root = req.path === "/api/v1" ? "v1" : req.path.startsWith("/apis/") ? req.path.slice(6) : null;
    if (root !== null && byVersion.has(root)) return reply(200, { resources: byVersion.get(root) });
    const listed = /^\/(?:api\/v1|apis\/([^/]+)\/[^/]+)\/namespaces\/wardensec\/([a-z]+)$/.exec(req.path);
    if (req.method === "GET" && listed) {
      const [, group = "", plural = ""] = listed;
      if (!lists(group, plural)) {
        forbidden.push(`${group || "core"}/${plural}`);
        return reply(403, { kind: "Status", reason: "Forbidden" });
      }
      return reply(200, {
        apiVersion: "meta.k8s.io/v1",
        kind: "PartialObjectMetadataList",
        metadata: { resourceVersion: "1" },
        items: [],
      });
    }
    return reply(404, { kind: "Status", reason: "NotFound" });
  };
  return {
    forbidden,
    deleter: new KubeDeleter({ transport, host: "fixture.invalid", token: async () => "t" }),
  };
}

describe("the retire's namespace discovery under its own grants", () => {
  it("lists every namespaced kind it discovers, SecurityGroupPolicy included, with only Role retire's rights", async () => {
    const { deleter, forbidden } = apiServer();
    await expect(deleter.contents("wardensec")).resolves.toEqual([]);
    expect(forbidden).toEqual([]);
  });
});
