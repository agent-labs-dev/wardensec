import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { parseAllDocuments } from "yaml";
import { packChart } from "../../tools/release/chart-pack.js";
import { chartValues, readChart, renderChart } from "../chart/render.js";
import { ROLLOUT_READ_RULES } from "../gate/kube/hands.js";
import { declaredImages, listOutgoingGeneration } from "../install/kube/admission-generations.js";
import { KubeClient, type KubeObject } from "../install/kube/client.js";
import { eksAccessManifest } from "../setup/eks-access.js";
import {
  type AccessAttributes,
  type ApiServer,
  envtestPlan,
  type Identity,
  startApiServer,
} from "../testing/apiserver.js";

// The chart's Kubernetes identities. The rendered form is held
// here on every machine; the rights it grants are then asked of the pinned local API server's own RBAC authorizer
// (src/testing/apiserver.ts) with SubjectAccessReviews and real requests.

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const CHART = readChart(join(ROOT, "charts", "wardensec"));
const values = chartValues(CHART) as {
  image: { ref: string };
  admission: { allowedImageRefsBySa: Record<string, string[]> };
};
for (const sa of Object.keys(values.admission.allowedImageRefsBySa))
  values.admission.allowedImageRefsBySa[sa] = [values.image.ref];
const RENDERED = renderChart(CHART, values);
type Rule = { apiGroups: string[]; resources: string[]; verbs: string[]; resourceNames?: string[] };
type Obj = Record<string, unknown> & {
  kind: string;
  metadata: { name: string; namespace?: string; [k: string]: unknown };
  rules?: Rule[];
  roleRef?: { kind: string; name: string };
  subjects?: { kind: string; name: string; namespace?: string }[];
};
const RBAC = (parseAllDocuments(RENDERED.files.get("rbac.yaml") ?? "").map((d) => d.toJS()) as Obj[]).filter(
  (d) => d !== null,
);
const role = (kind: string, name: string) => RBAC.find((o) => o.kind === kind && o.metadata.name === name);
const rulesOf = (...refs: [string, string][]) => refs.flatMap(([k, n]) => role(k, n)?.rules ?? []);

const DEFEND_OBJECTS = [
  "clusterroles/wardensec-defend",
  "clusterrolebindings/wardensec-defend",
  "validatingadmissionpolicies/wardensec-defend-guard",
  "validatingadmissionpolicybindings/wardensec-defend-guard",
];
const NAMED_CLUSTER_OBJECTS = [
  ...DEFEND_OBJECTS,
  "namespaces/wardensec",
  "validatingadmissionpolicies/wardensec-namespace",
  "validatingadmissionpolicybindings/wardensec-namespace",
  "validatingadmissionpolicies/wardensec-guard-shared",
  "validatingadmissionpolicybindings/wardensec-guard-shared",
  "validatingadmissionpolicies/wardensec-guard",
  "validatingadmissionpolicies/wardensec-guard-connect",
  "validatingadmissionpolicies/wardensec-images",
  "validatingadmissionpolicybindings/wardensec-guard",
  "validatingadmissionpolicybindings/wardensec-guard-connect",
  "validatingadmissionpolicybindings/wardensec-images",
  "clusterroles/wardensec-gate",
  "clusterroles/wardensec-retire",
  "clusterroles/wardensec-installer-read",
  // The scanner's cluster read, which the cluster administrator's manifest creates and the gate reads by name.
  "clusterroles/wardensec-reader",
  "clusterrolebindings/wardensec-gate",
  "clusterrolebindings/wardensec-breakglass",
  "clusterrolebindings/wardensec-retire",
  "clusterrolebindings/wardensec-installer-read",
  "clusterrolebindings/wardensec-reader",
];
// Adoption reads the API server's own Service and EndpointSlice (default/kubernetes) by name, get only: the gate
// names them, and no identity may write or delete them.
const ADOPTION_READS = ["services/kubernetes", "endpointslices/kubernetes"];
// The only named cluster objects the gate writes: the approved selection in its own namespace.
const GATE_WRITES = NAMED_CLUSTER_OBJECTS.filter((ref) => ref.startsWith("namespaces/"));
const ROLLOUT_READS: Rule[] = [
  { apiGroups: [""], resources: ["pods"], verbs: ["list"] },
  { apiGroups: ["apps"], resources: ["replicasets"], verbs: ["list"] },
  { apiGroups: ["batch"], resources: ["jobs"], verbs: ["list"] },
];
const rolloutRead = (r: Rule) => r.resources.some((n) => ["pods", "replicasets", "jobs"].includes(n));

describe("the chart's identities, as rendered", () => {
  it("are exactly these roles and bindings", () => {
    expect(RBAC.map((o) => `${o.kind} ${o.metadata.namespace ?? "-"} ${o.metadata.name}`)).toEqual([
      "ClusterRole - wardensec-gate",
      "ClusterRoleBinding - wardensec-gate",
      "ClusterRoleBinding - wardensec-breakglass",
      "Role wardensec gate",
      "RoleBinding wardensec gate",
      "ClusterRole - wardensec-retire",
      "ClusterRoleBinding - wardensec-retire",
      "Role wardensec retire",
      "RoleBinding wardensec retire",
      "ClusterRole - wardensec-installer-read",
      "ClusterRoleBinding - wardensec-installer-read",
      "Role wardensec installer-read",
      "RoleBinding wardensec installer-read",
      "Role wardensec scanner-runs",
      "RoleBinding wardensec scanner-runs",
      "ClusterRole - wardensec-reader",
      "ClusterRoleBinding - wardensec-reader",
      "Role wardensec console-reads",
      "RoleBinding wardensec console-reads",
    ]);
  });

  it("binds groups only, each to its own roles, and break glass to the gate's; the scanner and console their reads", () => {
    const bound = RBAC.filter((o) => o.kind.endsWith("Binding")).map(
      (o) =>
        `${o.metadata.name} -> ${o.roleRef?.name}: ${(o.subjects ?? []).map((s) => `${s.kind}/${s.name}`).join(",")}`,
    );
    expect(bound).toEqual([
      "wardensec-gate -> wardensec-gate: Group/wardensec-gate",
      "wardensec-breakglass -> wardensec-gate: Group/wardensec-breakglass",
      "gate -> gate: Group/wardensec-gate,Group/wardensec-breakglass",
      "wardensec-retire -> wardensec-retire: Group/wardensec-retire",
      "retire -> retire: Group/wardensec-retire",
      "wardensec-installer-read -> wardensec-installer-read: Group/wardensec-installers",
      "installer-read -> installer-read: Group/wardensec-installers",
      "scanner-runs -> scanner-runs: ServiceAccount/wardensec",
      "wardensec-reader -> wardensec-reader: ServiceAccount/wardensec",
      "console-reads -> console-reads: ServiceAccount/wardensec-console",
    ]);
  });

  // This test's subject changed: the chart now carries wardensec-reader, whose cluster read is a wildcard over named
  // API groups and includes pods by design. It is held to the guard's own reader rule here and in
  // tools/check-manifests.test.ts; every other role keeps the stricter rule.
  it("grants no wildcard, no Secret, no exec, attach or port-forward, and no namespaced Role a wardensec- name", () => {
    const others = RBAC.filter((o) => o.rules && !(o.kind === "ClusterRole" && o.metadata.name === "wardensec-reader"));
    for (const o of others) {
      const namespaced = o.kind === "Role" && o.metadata.namespace === "wardensec";
      const pods =
        namespaced && o.metadata.name === "installer-read"
          ? ["pods", "pods/log"]
          : namespaced && (o.metadata.name === "gate" || o.metadata.name === "retire")
            ? ["pods"]
            : [];
      for (const r of o.rules ?? []) {
        expect([...r.apiGroups, ...r.resources, ...r.verbs]).not.toContain("*");
        const held = r.resources.filter((x) => x === "secrets" || (x.startsWith("pods") && !pods.includes(x)));
        expect(held).toEqual([]);
      }
    }
    expect(RBAC.filter((o) => o.kind === "Role" && o.metadata.name.startsWith("wardensec-"))).toEqual([]);
    // Retire waits for a workload's pods and replica sets to go: it may list them and nothing more.
    const waits = (role("Role", "retire")?.rules ?? []).filter((r) =>
      r.resources.some((x) => x === "pods" || x === "replicasets"),
    );
    expect(waits.map((r) => [r.resources, r.verbs])).toEqual([
      [["replicasets"], ["list"]],
      [["pods"], ["list"]],
    ]);
    expect(role("Role", "gate")?.rules?.filter(rolloutRead)).toEqual(ROLLOUT_READS);
    expect(role("Role", "retire")?.rules?.filter(rolloutRead)).toEqual([
      { apiGroups: ["apps"], resources: ["replicasets"], verbs: ["list"] },
      { apiGroups: [""], resources: ["pods"], verbs: ["list"] },
      { apiGroups: ["batch"], resources: ["jobs"], verbs: ["list"] },
    ]);
    expect(rulesOf(["ClusterRole", "wardensec-retire"]).filter(rolloutRead)).toEqual([]);
    expect(ROLLOUT_READ_RULES).toEqual(ROLLOUT_READS);
    expect(rulesOf(["ClusterRole", "wardensec-gate"]).filter(rolloutRead)).toEqual([]);
    for (const r of rulesOf(["ClusterRole", "wardensec-reader"])) {
      expect(r.verbs.every((v) => v === "get" || v === "list")).toBe(true);
      expect((r.resources ?? []).filter((x) => x === "secrets" || x.includes("/"))).toEqual([]);
    }
  });

  it("grants bind, escalate, impersonate and a wildcard verb to no one, and writes no role or binding", () => {
    for (const o of RBAC) {
      for (const r of o.rules ?? []) {
        for (const verb of ["bind", "escalate", "impersonate", "*"]) {
          expect(r.verbs, `${o.kind} ${o.metadata.name}`).not.toContain(verb);
        }
      }
    }
    const gate = rulesOf(["ClusterRole", "wardensec-gate"], ["Role", "gate"]);
    const access = [
      "roles",
      "rolebindings",
      "clusterroles",
      "clusterrolebindings",
      "validatingadmissionpolicybindings",
    ];
    for (const r of gate.filter((x) => x.resources.some((res) => access.includes(res)))) {
      expect(r.verbs, JSON.stringify(r)).toEqual(
        r.resourceNames?.some((n) => n.startsWith("wardensec-defend")) ? ["get"] : ["get", "list"],
      );
    }
  });

  it("gives the gate no delete, and cluster-wide rights only by name", () => {
    const gate = rulesOf(["ClusterRole", "wardensec-gate"], ["Role", "gate"]);
    expect(gate.flatMap((r) => r.verbs)).not.toContain("delete");
    for (const r of rulesOf(["ClusterRole", "wardensec-gate"])) {
      expect(r.verbs).not.toContain("create");
      expect(r.resourceNames?.length, JSON.stringify(r)).toBeGreaterThan(0);
    }
    const named = rulesOf(["ClusterRole", "wardensec-gate"]).flatMap((r) =>
      (r.resourceNames ?? []).flatMap((n) => r.resources.map((res) => `${res}/${n}`)),
    );
    expect([...new Set(named)].sort()).toEqual([...NAMED_CLUSTER_OBJECTS, ...ADOPTION_READS].sort());
  });

  it("limits retirement patches to the named writer controllers in wardensec", () => {
    const clusterRetire = rulesOf(["ClusterRole", "wardensec-retire"]);
    const retire = rulesOf(["Role", "retire"]);
    expect([...new Set(clusterRetire.flatMap((r) => r.verbs))].sort()).toEqual(["delete", "get"]);
    expect(
      clusterRetire
        .filter((r) => r.verbs.includes("delete"))
        .flatMap((r) => r.resources.flatMap((res) => r.resourceNames?.map((name) => `${res}/${name}`) ?? []))
        .sort(),
    ).toEqual([...DEFEND_OBJECTS].sort());
    expect([...new Set(retire.flatMap((r) => r.verbs))].sort()).toEqual(["delete", "get", "list", "patch"]);
    expect(retire.filter((r) => r.verbs.includes("patch"))).toEqual([
      {
        apiGroups: ["apps"],
        resources: ["deployments/scale"],
        resourceNames: ["wardensec-console", "wardensec-egress", "wardensec-lane", "wardensec-preview"],
        verbs: ["patch"],
      },
      {
        apiGroups: ["batch"],
        resources: ["cronjobs"],
        resourceNames: ["wardensec", "wardensec-preview"],
        verbs: ["patch"],
      },
    ]);
    const installer = rulesOf(["ClusterRole", "wardensec-installer-read"], ["Role", "installer-read"]);
    expect([...new Set(installer.flatMap((r) => r.verbs))].sort()).toEqual(["get", "list"]);
  });

  // Retire stops every Deployment it owns before any delete (src/gate/retire/kube.ts freeze), so the scale grant
  // names each Deployment the chart renders.
  it("lets retire scale every Deployment the chart renders", () => {
    const deployments = [...RENDERED.files.values()]
      .flatMap((text) => parseAllDocuments(text).map((d) => d.toJS() as Obj | null))
      .filter((o): o is Obj => o?.kind === "Deployment")
      .map((o) => o.metadata.name);
    expect(deployments.length).toBeGreaterThan(0);
    const scale = rulesOf(["Role", "retire"]).filter(
      (r) => r.apiGroups.includes("apps") && r.resources.includes("deployments/scale") && r.verbs.includes("patch"),
    );
    const names = scale.flatMap((r) => r.resourceNames ?? []);
    for (const name of deployments) expect(names, name).toContain(name);
  });

  it("lets the installers read every kind R11's image read lists in wardensec, and a pod's log", () => {
    const client = readFileSync(join(ROOT, "src", "install", "kube", "client.ts"), "utf8");
    const methods = (from: string, to: string) => client.slice(client.indexOf(from), client.indexOf(to));
    const installerReads =
      methods("  async workloadObjects(", "  async rolloutObjects(") + methods("  async logTail(", "  dryRunApply(");
    const rolloutReads = methods("  async rolloutObjects(", "  async logTail(");
    const readsOf = (text: string) =>
      [
        ...text.matchAll(/`\/apis?\/(?:([a-z0-9.-]+)\/)?v1\/namespaces\/\$\{namespace\}\/(\w+)(\/\$\{pod\}\/log)?`/g),
      ].map(([, group, resource, log]) => ({
        group: group ?? "",
        resource: log ? `${resource}/log` : `${resource}`,
        verb: log ? "get" : "list",
      }));
    const reads = readsOf(installerReads);
    expect(reads.map((r) => r.resource).sort()).toEqual(["deployments", "jobs", "pods", "pods/log"]);
    expect(readsOf(rolloutReads)).toEqual([
      { group: "", resource: "pods", verb: "list" },
      { group: "apps", resource: "replicasets", verb: "list" },
      { group: "batch", resource: "jobs", verb: "list" },
    ]);
    const rules = role("Role", "installer-read")?.rules ?? [];
    for (const { group, resource, verb } of reads) {
      const ok = rules.some(
        (r) => r.apiGroups.includes(group) && r.resources.includes(resource) && r.verbs.includes(verb),
      );
      expect(ok, `${group}/${resource} ${verb}`).toBe(true);
    }
  });

  // This test's subject changed: the deploy template it was ported from is deleted, so the chart's scanner-runs is held
  // to that template's Job read rule and binding as literals, with the lane's two Lease rules after them.
  it("holds the scanner's Job read rule and its one binding, then the lane's Lease rules", () => {
    expect(role("Role", "scanner-runs")?.metadata.namespace).toBe("wardensec");
    expect(role("Role", "scanner-runs")?.rules).toEqual([
      { apiGroups: ["batch"], resources: ["jobs"], verbs: ["get", "list"] },
      { apiGroups: ["coordination.k8s.io"], resources: ["leases"], verbs: ["create"] },
      {
        apiGroups: ["coordination.k8s.io"],
        resources: ["leases"],
        resourceNames: ["wardensec-lane"],
        verbs: ["get", "update"],
      },
    ]);
    const binding = role("RoleBinding", "scanner-runs") as Obj;
    expect(binding.metadata.namespace).toBe("wardensec");
    expect({ roleRef: binding.roleRef, subjects: binding.subjects }).toEqual({
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "scanner-runs" },
      subjects: [{ kind: "ServiceAccount", name: "wardensec", namespace: "wardensec" }],
    });
  });
});

const GATE: Identity = { user: "wardensec-gate", groups: ["wardensec-gate"] };
const BREAKGLASS: Identity = { user: "keeper-1", groups: ["wardensec-breakglass"] };
const RETIRE: Identity = { user: "wardensec-retire", groups: ["wardensec-retire"] };
const INSTALLER: Identity = { user: "wardensec-installer", groups: ["wardensec-installers"] };
const SCANNER: Identity = {
  user: "system:serviceaccount:wardensec:wardensec",
  groups: ["system:serviceaccounts", "system:serviceaccounts:wardensec"],
};
const GROUPS: Record<string, string> = {
  namespaces: "",
  validatingadmissionpolicies: "admissionregistration.k8s.io",
  validatingadmissionpolicybindings: "admissionregistration.k8s.io",
  clusterroles: "rbac.authorization.k8s.io",
  clusterrolebindings: "rbac.authorization.k8s.io",
  services: "",
  endpointslices: "discovery.k8s.io",
};
const named = (verb: string, ref: string): AccessAttributes => {
  const [resource, name] = ref.split("/") as [string, string];
  return { verb, resource, name, group: GROUPS[resource] ?? "" };
};
const NAMESPACED: AccessAttributes[] = [
  { verb: "", resource: "configmaps" },
  { verb: "", resource: "serviceaccounts" },
  { verb: "", resource: "services" },
  { verb: "", resource: "deployments", group: "apps" },
  { verb: "", resource: "cronjobs", group: "batch" },
  { verb: "", resource: "networkpolicies", group: "networking.k8s.io" },
];
// The cluster administrator's manifest creates these in wardensec; the gate reads them and never writes them.
const NAMESPACED_ACCESS: AccessAttributes[] = [
  { verb: "", resource: "roles", group: "rbac.authorization.k8s.io" },
  { verb: "", resource: "rolebindings", group: "rbac.authorization.k8s.io" },
];

const plan = envtestPlan();
describe.skipIf(plan.mode === "skip")(
  `the chart's identities on a local API server${plan.mode === "skip" ? ` [skipped: ${plan.reason}]` : ""}`,
  () => {
    let server: ApiServer;
    const can = (who: Identity, a: AccessAttributes) => server.can(who, a);

    beforeAll(async () => {
      server = await startApiServer();
      const ns = RENDERED.objects.find((o) => o.kind === "Namespace") as Obj;
      const adminClient = new KubeClient(server.clientOptions({ user: "envtest-admin", groups: ["system:masters"] }));
      const initial = structuredClone(ns);
      delete initial.metadata.annotations;
      expect(await adminClient.createAccessObject(initial)).not.toBeNull();
      await server.create({ apiVersion: "v1", kind: "Namespace", metadata: { name: "elsewhere" } });
      // The guard first, then the identities, as the cluster administrator's manifest applies them under the gate's
      // field manager, which the guard must admit.
      const guard = RENDERED.objects.filter(
        (o) =>
          String(o.kind).startsWith("ValidatingAdmissionPolicy") &&
          String((o.metadata as Obj["metadata"]).name).startsWith("wardensec-guard"),
      ) as Obj[];
      const bootstrap = { user: "wardensec-gate", groups: ["wardensec-gate", "system:masters"] };
      const bootClient = new KubeClient(server.clientOptions({ user: bootstrap.user, groups: ["system:masters"] }));
      for (const o of guard) expect((await bootClient.apply(o)).ok, o.metadata.name).toBe(true);
      const outsider = { user: "someone", groups: ["system:masters"] };
      const probe = { apiVersion: "v1", kind: "ConfigMap", metadata: { name: "probe", namespace: "wardensec" } };
      await server.eventually(async () =>
        (await server.create(probe, { as: outsider, dryRun: true })).status >= 400 ? true : undefined,
      );
      for (const o of RBAC) {
        expect((await server.create(o, { as: bootstrap })).status, `${o.kind} ${o.metadata.name}`).toBe(201);
      }
    }, 120_000);
    afterAll(async () => {
      await server?.stop();
    });

    it("grants only a named controller ServiceAccount GET outside wardensec", async () => {
      const { tgz, tgzSha256 } = packChart(join(ROOT, "charts", "wardensec"), 1);
      const namespace = "elsewhere";
      const name = "aws-load-balancer-controller";
      const account = { namespace, name };
      const source = eksAccessManifest(
        tgz,
        tgzSha256,
        "abcdefgh",
        "1.32",
        undefined,
        undefined,
        undefined,
        undefined,
        account,
      );
      const objects = parseAllDocuments(source)
        .map((doc) => doc.toJS() as Obj)
        .filter((obj) => obj.metadata.namespace === namespace);
      expect(objects.map((obj) => obj.kind)).toEqual(["Role", "RoleBinding"]);
      const sa = { apiVersion: "v1", kind: "ServiceAccount", metadata: account };
      expect((await server.create(sa)).status).toBe(201);
      for (const object of objects) expect((await server.create(object)).status).toBe(201);

      const ref = { apiVersion: "v1", kind: "ServiceAccount", ...account } as const;
      const installer = new KubeClient(server.clientOptions(INSTALLER));
      expect(await installer.get(ref)).toMatchObject(sa);
      for (const verb of ["get", "list", "watch", "create", "patch", "update", "delete"]) {
        for (const resource of ["serviceaccounts", "pods", "secrets", "roles", "rolebindings"]) {
          const a = { verb, resource, namespace, name, group: GROUPS[resource] ?? "" };
          expect(await can(INSTALLER, a)).toBe(verb === "get" && resource === "serviceaccounts");
        }
      }
      expect(await can(INSTALLER, { verb: "get", resource: "serviceaccounts", namespace, name: "default" })).toBe(
        false,
      );
      expect(await can(INSTALLER, { verb: "get", resource: "serviceaccounts", namespace: "default", name })).toBe(
        false,
      );
    });

    it("limits the namespace selection grant to gate and customer break-glass", async () => {
      const sa = (name: string): Identity => ({
        user: `system:serviceaccount:wardensec:${name}`,
        groups: ["system:serviceaccounts", "system:serviceaccounts:wardensec"],
      });
      for (const who of [
        GATE,
        BREAKGLASS,
        sa("wardensec-console"),
        SCANNER,
        sa("wardensec-secrets-reader"),
        sa("wardensec-egress"),
        sa("wardensec-reader"),
        INSTALLER,
        RETIRE,
      ]) {
        for (const verb of ["get", "list", "create", "patch", "update", "delete"]) {
          expect(
            await can(who, {
              verb,
              group: "scheduling.k8s.io",
              resource: "priorityclasses",
              name: "wardensec-live-reader",
            }),
          ).toBe(false);
        }
        for (const resource of [
          "validatingadmissionpolicies",
          "validatingadmissionpolicybindings",
          "mutatingadmissionpolicies",
          "mutatingadmissionpolicybindings",
          "mutatingwebhookconfigurations",
          "validatingwebhookconfigurations",
        ]) {
          for (const verb of ["create", "patch", "update", "delete"])
            expect(
              await can(who, { group: "admissionregistration.k8s.io", resource, verb }),
              `${who.user} ${verb} ${resource}`,
            ).toBe(false);
        }
        for (const ref of NAMED_CLUSTER_OBJECTS.filter((ref) => ref.startsWith("validatingadmission"))) {
          for (const verb of ["create", "patch", "update", "delete"])
            expect(await can(who, named(verb, ref)), `${who.user} ${verb} ${ref}`).toBe(
              who === RETIRE && verb === "delete" && DEFEND_OBJECTS.includes(ref),
            );
        }
        for (const verb of ["patch", "update"]) {
          expect(await can(who, { verb, resource: "namespaces", name: "wardensec" }), `${who.user} ${verb}`).toBe(
            who === GATE || who === BREAKGLASS,
          );
          expect(await can(who, { verb, resource: "namespaces", name: "elsewhere" })).toBe(false);
          for (const subresource of ["status", "finalize"])
            expect(await can(who, { verb, resource: "namespaces", subresource, name: "wardensec" })).toBe(false);
        }
      }
    });

    it("refuses a GitOps workload before admission, reads with the manifest's grants only and admits the authorized revision", async () => {
      const client = new KubeClient(server.clientOptions(GATE));
      const deny = (who: Identity, resource: string, group: string) =>
        can(who, { verb: "list", resource, group, namespace: "wardensec" });

      const policy = RENDERED.objects.find(
        (o) => o.kind === "ValidatingAdmissionPolicy" && (o.metadata as Obj["metadata"]).name === "wardensec-images",
      ) as KubeObject;
      const binding = RENDERED.objects.find(
        (o) =>
          o.kind === "ValidatingAdmissionPolicyBinding" && (o.metadata as Obj["metadata"]).name === "wardensec-images",
      ) as KubeObject;
      const console = structuredClone(
        RENDERED.objects.find(
          (o) => o.kind === "Deployment" && (o.metadata as Obj["metadata"]).name === "wardensec-console",
        ),
      ) as KubeObject;
      const container = (console.spec as { template: { spec: { containers: { image: string }[] } } }).template.spec
        .containers[0];
      if (container === undefined) throw new Error("the console has no container");
      const previous = container.image;
      const target = `registry.invalid/wardensec@sha256:${"e".repeat(64)}`;
      container.image = target;
      expect(declaredImages(policy.spec)?.wardensec).toEqual([previous]);
      const bootstrap = new KubeClient(server.clientOptions({ user: GATE.user, groups: ["system:masters"] }));
      expect((await bootstrap.apply(policy)).ok).toBe(true);
      expect((await bootstrap.apply(binding)).ok).toBe(true);
      const pipeline: Identity = { user: "system:serviceaccount:wardensec:gitops", groups: ["system:masters"] };
      await server.eventually(async () => {
        const denied = await server.create(console, { as: pipeline, dryRun: true });
        return denied.status === 403 && JSON.stringify(denied.body).includes("wardensec-images") ? true : undefined;
      });

      const live = await server.get("rbac.authorization.k8s.io/v1", "Role", "gate", "wardensec");
      const held = live.body as Obj;
      expect(held.rules?.filter(rolloutRead)).toEqual(ROLLOUT_READ_RULES);
      expect(await client.rolloutObjects("wardensec")).toEqual({ pods: [], replicaSets: [], jobs: [] });
      for (const {
        resources: [resource = ""],
        apiGroups: [group = ""],
      } of ROLLOUT_READS) {
        expect(await deny(GATE, resource, group)).toBe(true);
        // Retire waits for a workload's pods, replica sets and jobs to go, so it may list all three.
        expect(await deny(RETIRE, resource, group)).toBe(true);
        expect(await deny({ user: "unrelated", groups: [] }, resource, group)).toBe(false);
        expect(await deny(INSTALLER, resource, group)).toBe(resource === "pods" || resource === "jobs");
        expect(await can(GATE, { verb: "list", resource, group, namespace: "elsewhere" })).toBe(false);
        expect(await can(GATE, { verb: "list", resource, group })).toBe(false);
        for (const verb of ["get", "watch", "create", "patch", "update", "delete", "deletecollection"]) {
          expect(
            await can(GATE, {
              verb,
              resource,
              group,
              namespace: "wardensec",
              ...(verb === "get" ? { name: "probe" } : {}),
            }),
          ).toBe(false);
        }
      }
      expect(await can(GATE, { verb: "get", resource: "pods", subresource: "log", namespace: "wardensec" })).toBe(
        false,
      );
      const nextGen = "e".repeat(64);
      const source = chartValues(CHART) as {
        genesis: { releaseSha256: string };
        admission: { allowedImageRefsBySa: Record<string, string[]> };
      };
      const oldGen = source.genesis.releaseSha256;
      source.genesis.releaseSha256 = nextGen;
      for (const sa of Object.keys(source.admission.allowedImageRefsBySa))
        source.admission.allowedImageRefsBySa[sa] = [target];
      const next = renderChart(CHART, source).objects.find(
        (o) => o.kind === "ValidatingAdmissionPolicy" && (o.metadata as Obj["metadata"]).name === "wardensec-images",
      );
      if (!next) throw new Error("missing policy");
      const approved = listOutgoingGeneration(next, { sha256: oldGen, image: previous });
      expect(await client.apply(approved)).toMatchObject({ ok: false, status: 403 });
      expect(await bootstrap.apply(approved)).toMatchObject({ ok: true });
      const ns = structuredClone(RENDERED.objects.find((o) => o.kind === "Namespace")) as Obj;
      ns.metadata.annotations = {
        "wardensec.ai/current-generation": nextGen,
        "wardensec.ai/scanner-generation": nextGen,
        "wardensec.ai/leaving-generation": oldGen,
      };
      expect(await client.apply(ns)).toMatchObject({ ok: true });
      await server.eventually(async () =>
        (await server.create(console, { as: pipeline, dryRun: true })).status === 201 ? true : undefined,
      );

      const guard = RENDERED.objects.find(
        (o) => o.kind === "ValidatingAdmissionPolicy" && (o.metadata as Obj["metadata"]).name === "wardensec-guard",
      ) as KubeObject;
      expect(await client.apply(guard)).toMatchObject({ ok: false, status: 403 });
      const legacy = {
        ...role("Role", "gate"),
        metadata: { name: "gate", namespace: "wardensec", resourceVersion: held.metadata.resourceVersion },
        rules: held.rules?.filter((r) => !rolloutRead(r)),
      };
      // RBAC refuses the gate any Role write; the guard refuses even a manager holding more.
      expect((await server.update(legacy, { as: GATE, dryRun: true })).status).toBe(403);
      await server.eventually(async () => {
        const dropped = await server.update(legacy, {
          as: { user: GATE.user, groups: [...(GATE.groups ?? []), "system:masters"] },
          dryRun: true,
        });
        return dropped.status === 403 &&
          JSON.stringify(dropped.body).includes("namespaced list rules for pods, ReplicaSets and Jobs")
          ? true
          : undefined;
      });
      expect(await client.rolloutObjects("wardensec")).toEqual({ pods: [], replicaSets: [], jobs: [] });
    }, 45_000);

    it("lets the gate and break glass create, patch and update the chart's kinds in wardensec, and nowhere else", async () => {
      for (const who of [GATE, BREAKGLASS]) {
        for (const a of NAMESPACED) {
          for (const verb of ["get", "list", "create", "patch", "update"]) {
            expect(await can(who, { ...a, verb, namespace: "wardensec" }), `${who.user} ${verb} ${a.resource}`).toBe(
              true,
            );
          }
          expect(await can(who, { ...a, verb: "create", namespace: "elsewhere" }), a.resource).toBe(false);
        }
        for (const a of NAMESPACED_ACCESS) {
          for (const verb of ["get", "list"]) {
            expect(await can(who, { ...a, verb, namespace: "wardensec" }), `${who.user} ${verb} ${a.resource}`).toBe(
              true,
            );
          }
          for (const verb of ["create", "patch", "update", "delete", "bind", "escalate"]) {
            expect(await can(who, { ...a, verb, namespace: "wardensec" }), `${who.user} ${verb} ${a.resource}`).toBe(
              false,
            );
          }
        }
      }
    });

    it("lets the gate patch only its namespace and the named admission policies, and read the other named objects", async () => {
      for (const ref of NAMED_CLUSTER_OBJECTS) {
        expect(await can(GATE, named("get", ref)), `get ${ref}`).toBe(true);
        for (const verb of ["patch", "update"]) {
          expect(await can(GATE, named(verb, ref)), `${verb} ${ref}`).toBe(GATE_WRITES.includes(ref));
        }
      }
      for (const ref of ADOPTION_READS) {
        expect(await can(GATE, { ...named("get", ref), namespace: "default" }), `get ${ref}`).toBe(true);
        for (const verb of ["patch", "update", "delete"]) {
          expect(await can(GATE, { ...named(verb, ref), namespace: "default" }), `${verb} ${ref}`).toBe(false);
        }
      }
      for (const ref of [
        "namespaces/kube-system",
        "validatingadmissionpolicies/someone-elses",
        "clusterroles/cluster-admin",
        "clusterrolebindings/cluster-admin",
      ]) {
        for (const verb of ["patch", "update"]) expect(await can(GATE, named(verb, ref)), `${verb} ${ref}`).toBe(false);
      }
    });

    it("never lets the gate delete anything", async () => {
      for (const ref of NAMED_CLUSTER_OBJECTS) expect(await can(GATE, named("delete", ref)), ref).toBe(false);
      for (const a of NAMESPACED) {
        expect(await can(GATE, { ...a, verb: "delete", namespace: "wardensec" }), a.resource).toBe(false);
        expect(await can(GATE, { ...a, verb: "deletecollection", namespace: "wardensec" }), a.resource).toBe(false);
      }
    });

    it("denies escalating or binding any role and creating or changing any binding", async () => {
      const chartRoles = RBAC.filter((o) => o.kind === "ClusterRole" || o.kind === "Role");
      for (const who of [GATE, BREAKGLASS]) {
        for (const o of chartRoles) {
          const resource = o.kind === "ClusterRole" ? "clusterroles" : "roles";
          for (const verb of ["escalate", "bind", "patch", "update"]) {
            expect(
              await can(who, {
                verb,
                resource,
                name: o.metadata.name,
                group: "rbac.authorization.k8s.io",
                ...(o.kind === "Role" ? { namespace: "wardensec" } : {}),
              }),
              `${who.user} ${verb} ${o.kind} ${o.metadata.name}`,
            ).toBe(false);
          }
        }
        expect(
          await can(who, { verb: "create", group: GROUPS.clusterrolebindings, resource: "clusterrolebindings" }),
        ).toBe(false);
        for (const verb of ["impersonate"]) {
          for (const resource of ["users", "groups", "serviceaccounts"]) {
            expect(await can(who, { verb, resource }), `${verb} ${resource}`).toBe(false);
          }
        }
      }
      // The chain the standing role once held: widen retire's role, then bind it to the gate. Both are refused.
      const retire = role("ClusterRole", "wardensec-retire") as Obj;
      const wider = { ...retire, rules: [{ apiGroups: ["*"], resources: ["*"], verbs: ["*"] }] };
      expect((await server.update(wider, { as: GATE, dryRun: true })).status).toBe(403);
      const binding = role("ClusterRoleBinding", "wardensec-retire") as Obj;
      const rebound = {
        ...binding,
        subjects: [
          ...(binding.subjects ?? []),
          { apiGroup: "rbac.authorization.k8s.io", kind: "Group", name: "wardensec-gate" },
        ],
      };
      expect((await server.update(rebound, { as: GATE, dryRun: true })).status).toBe(403);
      const vapb = RENDERED.objects.find(
        (o) =>
          o.kind === "ValidatingAdmissionPolicyBinding" && (o.metadata as Obj["metadata"]).name === "wardensec-guard",
      ) as Obj;
      expect(
        (
          await server.update(
            { ...vapb, spec: { ...(vapb.spec as Record<string, unknown>), validationActions: ["Audit"] } },
            { as: GATE, dryRun: true },
          )
        ).status,
      ).toBe(403);
    });

    it("never lets the gate bind cluster-admin, including through a namespaced binding", async () => {
      expect(await can(GATE, named("bind", "clusterroles/cluster-admin"))).toBe(false);
      expect(await can(GATE, named("escalate", "clusterroles/cluster-admin"))).toBe(false);
      const crb = {
        apiVersion: "rbac.authorization.k8s.io/v1",
        kind: "ClusterRoleBinding",
        metadata: { name: "wardensec-escalated" },
        roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "cluster-admin" },
        subjects: [{ apiGroup: "rbac.authorization.k8s.io", kind: "Group", name: "wardensec-gate" }],
      };
      expect((await server.create(crb, { as: GATE, dryRun: true })).status).toBe(403);
      const rb = {
        ...crb,
        kind: "RoleBinding",
        metadata: { name: "escalated", namespace: "wardensec" },
      };
      expect((await server.create(rb, { as: GATE, dryRun: true })).status).toBe(403);
    });

    it("limits retire deletes and writer patches to the approved scope", async () => {
      for (const ref of NAMED_CLUSTER_OBJECTS) {
        expect(await can(RETIRE, named("delete", ref)), ref).toBe(DEFEND_OBJECTS.includes(ref));
        if (DEFEND_OBJECTS.includes(ref)) {
          expect(await can(RETIRE, named("get", ref))).toBe(true);
          expect(await can(RETIRE, named("delete", ref + "-other"))).toBe(false);
        }
        for (const verb of ["create", "patch", "update"]) expect(await can(RETIRE, named(verb, ref)), ref).toBe(false);
      }
      expect(await can(RETIRE, named("delete", "namespaces/kube-system"))).toBe(false);
      for (const ref of ADOPTION_READS) {
        for (const verb of ["delete", "patch", "update"]) {
          expect(await can(RETIRE, { ...named(verb, ref), namespace: "default" }), `${verb} ${ref}`).toBe(false);
        }
      }
      for (const a of NAMESPACED) {
        expect(await can(RETIRE, { ...a, verb: "delete", namespace: "wardensec" }), a.resource).toBe(true);
        for (const verb of ["create", "patch", "update"]) {
          expect(await can(RETIRE, { ...a, verb, namespace: "wardensec" }), `${verb} ${a.resource}`).toBe(false);
        }
        expect(await can(RETIRE, { ...a, verb: "delete", namespace: "elsewhere" }), a.resource).toBe(false);
      }
      for (const writer of [
        { group: "batch", resource: "cronjobs", name: "wardensec" },
        { group: "apps", resource: "deployments", subresource: "scale", name: "wardensec-console" },
        { group: "apps", resource: "deployments", subresource: "scale", name: "wardensec-preview" },
      ]) {
        const patch = { ...writer, verb: "patch", namespace: "wardensec" };
        expect(await can(RETIRE, patch)).toBe(true);
        expect(await can(RETIRE, { ...patch, name: "customer" })).toBe(false);
        expect(await can(RETIRE, { ...patch, namespace: "elsewhere" })).toBe(false);
      }
      // The pod security group policy is the administrator's: retire lists it to see the namespace whole, no more.
      const policies = { group: "vpcresources.k8s.aws", resource: "securitygrouppolicies", namespace: "wardensec" };
      for (const verb of ["list", "get", "create", "patch", "update", "delete"])
        expect(await can(RETIRE, { ...policies, verb }), verb).toBe(verb === "list");
    });

    it("lets the installer only read, and never a Secret", async () => {
      for (const ref of NAMED_CLUSTER_OBJECTS) expect(await can(INSTALLER, named("get", ref)), ref).toBe(true);
      for (const a of NAMESPACED) {
        for (const verb of ["get", "list"]) {
          expect(await can(INSTALLER, { ...a, verb, namespace: "wardensec" }), `${verb} ${a.resource}`).toBe(true);
        }
        for (const verb of ["create", "patch", "update", "delete"]) {
          expect(await can(INSTALLER, { ...a, verb, namespace: "wardensec" }), `${verb} ${a.resource}`).toBe(false);
        }
      }
      expect(await can(INSTALLER, { verb: "get", resource: "secrets", namespace: "wardensec" })).toBe(false);
    });

    it("grants no one exec, attach or port-forward in wardensec", async () => {
      for (const who of [GATE, BREAKGLASS, RETIRE, INSTALLER, SCANNER]) {
        for (const subresource of ["exec", "attach", "portforward"]) {
          const a = { verb: "create", resource: "pods", subresource, namespace: "wardensec" };
          expect(await can(who, a), `${who.user} ${subresource}`).toBe(false);
        }
      }
    });

    // The subject moved with the chart's ClusterRole wardensec-reader: the scanner reads Jobs in every namespace, as it
    // reads the rest of the cluster, and still writes and watches none.
    it("lets the scanner get and list Jobs, through its cluster read, and never write or watch one", async () => {
      for (const namespace of ["wardensec", "elsewhere"]) {
        for (const verb of ["get", "list"]) {
          expect(
            await can(SCANNER, { verb, resource: "jobs", group: "batch", namespace }),
            `${verb} ${namespace}`,
          ).toBe(true);
        }
        for (const verb of ["create", "delete", "patch", "update", "watch"]) {
          expect(
            await can(SCANNER, { verb, resource: "jobs", group: "batch", namespace }),
            `${verb} ${namespace}`,
          ).toBe(false);
        }
      }
    });
  },
);
