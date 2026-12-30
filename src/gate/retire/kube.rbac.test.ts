import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseAllDocuments } from "yaml";
import type { HttpRequest } from "../../awslite/http.js";
import { chartValues, readChart, renderChart } from "../../chart/render.js";
import { KEEP_CONTROLLERS } from "../../footprint/uninstall-controllers.js";
import { KUBE_KINDS } from "../../install/kube/address.js";
import { redactString } from "../../redact/log-text.js";
import { cleanupTimeoutDetail, pendingObject } from "./index.js";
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

function apiServer(items: Record<string, unknown[]> = {}) {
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
        items: items[plural] ?? [],
      });
    }
    return reply(404, { kind: "Status", reason: "NotFound" });
  };
  return {
    forbidden,
    deleter: new KubeDeleter({ transport, host: "fixture.invalid", token: async () => "t" }),
  };
}

const deletionTimestamp = "2026-12-24T07:00:00Z";
const meta = (name: string, extra: object) => ({
  metadata: { name, namespace: "wardensec", uid: name, resourceVersion: "1", labels: {}, ...extra },
});
// The two readers of a timeout refuse any other character (readKubeAnswer, install/uninstall-ports-model.ts).
const ACCEPTED = /^Kubernetes cleanup timed out after 3 minutes\. Still present: [a-zA-Z0-9., /-]+$/;

describe("the retire's namespace discovery under its own grants", () => {
  it("lists every namespaced kind it discovers, SecurityGroupPolicy included, with only Role retire's rights", async () => {
    const { deleter, forbidden } = apiServer();
    await expect(deleter.contents("wardensec")).resolves.toEqual([]);
    expect(forbidden).toEqual([]);
  });

  it("names the finalizers a terminating object waits on, and says to keep the controllers that clear them", async () => {
    const { deleter } = apiServer({
      services: [
        meta("web", { deletionTimestamp, finalizers: ["service.k8s.aws/resources", "foregroundDeletion"] }),
        // Not asked to go yet, so its finalizer holds nothing.
        meta("db", { finalizers: ["service.k8s.aws/resources"] }),
      ],
      configmaps: [
        meta("odd", { deletionTimestamp, finalizers: ["not a finalizer; kubectl", 7, "orphan"] }),
        meta("plain", { deletionTimestamp }),
      ],
    });
    const pending = (await deleter.contents("wardensec")).map(pendingObject).sort();
    expect(pending).toEqual([
      "configmaps/odd",
      "configmaps/plain",
      "services/db",
      "services/web held by finalizer service.k8s.aws/resources",
    ]);
    // The wait withholds a name that redaction would change.
    for (const name of pending) expect(redactString(name)).toBe(name);
    const held = cleanupTimeoutDetail(pending, []);
    expect(held).toContain("Still present: services/web held by finalizer service.k8s.aws/resources, configmaps/odd,");
    expect(held).toContain(
      "services/db. Keep the AWS Load Balancer Controller and the Warden access entries in place until removal finishes.",
    );
    const both = cleanupTimeoutDetail(pending, ["pods/a"]);
    expect(both).toContain("Parent could not be verified for pods/a. Keep the AWS");
    for (const detail of [held, both]) {
      expect(detail).toMatch(ACCEPTED);
      // Stripping a finalizer strands what the controller was going to delete.
      expect(detail).not.toMatch(/kubectl|patch/);
    }
    expect(cleanupTimeoutDetail(["jobs/scan"], [])).toBe(
      "Kubernetes cleanup timed out after 3 minutes. Still present: jobs/scan",
    );
  });

  it("names the EKS network policy controller for its finalizer, and only the controllers that hold something", async () => {
    const { deleter } = apiServer({
      networkpolicies: [meta("deny", { deletionTimestamp, finalizers: ["networking.k8s.aws/resources"] })],
    });
    const pending = (await deleter.contents("wardensec")).map(pendingObject);
    expect(cleanupTimeoutDetail(pending, [])).toBe(
      "Kubernetes cleanup timed out after 3 minutes. Still present: networkpolicies/deny held by finalizer networking.k8s.aws/resources. Keep the EKS network policy controller and the Warden access entries in place until removal finishes. They clear what the Kubernetes objects wait for.",
    );
    const lbc = "the AWS Load Balancer Controller";
    const eso = "External Secrets";
    const network = "the EKS network policy controller";
    for (const [finalizers, controllers] of [
      [["service.k8s.aws/resources"], lbc],
      [["elbv2.k8s.aws/resources", "service.k8s.aws/resources"], lbc],
      [["ingress.k8s.aws/resources"], lbc],
      [["group.ingress.k8s.aws/shared"], lbc],
      [["externalsecrets.external-secrets.io/externalsecret-cleanup"], eso],
      [["external-secrets.io/cleanup"], eso],
      [["finalizer.external-secrets.io"], eso],
      [["networking.k8s.aws/resources", "service.k8s.aws/resources"], `${lbc}, ${network}`],
      [["example.com/hold"], "the controllers that own these finalizers"],
      // What follows the slash is its owner's to choose, so another controller's domain there names nobody.
      ...[
        "example.com/cleanup.external-secrets.io",
        "example.com/cleanup.external-secrets.io/a",
        "example.com/networking.k8s.aws/resources",
        "example.com/x.service.k8s.aws",
        "external-secrets.io.example.com/hold",
        ["not", "external-secrets.io/hold"].join(""),
      ].map((f) => [[f], "the controllers that own these finalizers"] as const),
      [
        ["example.com/hold", "networking.k8s.aws/resources"],
        `${network}, the controllers that own the other finalizers`,
      ],
    ] as const) {
      const detail = cleanupTimeoutDetail(
        [pendingObject({ plural: "x", name: "a", terminating: true, finalizers })],
        [],
      );
      expect(detail).toContain(`. Keep ${controllers} and the Warden access entries in place`);
      expect(detail).toMatch(ACCEPTED);
    }
    // Before approval nothing has been read, so the preview names all three.
    for (const name of [lbc, eso, network]) expect(KEEP_CONTROLLERS).toContain(name);
  });

  it("keeps a timeout inside what its readers accept, however many finalizers and objects it has to name", async () => {
    // The most one object contributes: eight finalizers of 253 characters.
    const finalizers = Array.from({ length: 8 }, (_, i) => `networking.k8s.aws/${i}`.padEnd(253, "a"));
    const services = Array.from({ length: 20 }, (_, i) => meta(`held-${i}`, { deletionTimestamp, finalizers }));
    const { deleter } = apiServer({ configmaps: [meta("free", { deletionTimestamp })], services });
    const pending = (await deleter.contents("wardensec")).map(pendingObject);
    expect(pending).toHaveLength(21);
    expect(pending.join(", ").length).toBeGreaterThan(32_768);

    const pods = Array.from({ length: 20_000 }, (_, i) => `pods/${`p${i}-`.padEnd(253, "b")}`);
    for (const unverified of [[], pods]) {
      const detail = cleanupTimeoutDetail(pending, unverified);
      expect(detail.length).toBeLessThan(28_000);
      expect(detail).toMatch(ACCEPTED);
      // What a person acts on survives the cut: a held object whole, the count left out, the controller to keep.
      expect(detail).toContain(`Still present: services/held-0 held by finalizer ${finalizers.join(" and ")}, `);
      const shown = detail.match(/services\/held-/g)?.length ?? 0;
      expect(shown).toBeGreaterThan(0);
      expect(detail).toContain(`, and ${21 - shown} more objects. `);
      expect(detail).toContain(" Keep the EKS network policy controller and the Warden access entries in place");
    }
    // A crowd of objects nothing holds never pushes out the one that is held.
    const crowded = cleanupTimeoutDetail([...pods, "services/web held by finalizer service.k8s.aws/resources"], []);
    expect(crowded).toContain("Still present: services/web held by finalizer service.k8s.aws/resources, pods/p0-");
    expect(crowded.length).toBeLessThan(28_000);
    expect(crowded).toMatch(ACCEPTED);
  });
});
