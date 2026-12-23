import { describe, expect, it } from "vitest";
import { ProofRenderError } from "../names.js";
import { type ClusterFlag, copyRbac, DATA_KINDS, type Rule, rulesAreFenced, type SourceBinding } from "./rbac.js";

const RUN = "r1a2b3";
const SA = { kind: "ServiceAccount", name: `foothold-${RUN}-f1`, namespace: "wardensec-proof" };

// The source ServiceAccount's RBAC as Warden's cluster record holds it: a workload role that reads its namespace's
// config, secrets and pods, plus a broad cluster role with every shape the copy must not carry.
const SOURCE: SourceBinding[] = [
  {
    kind: "RoleBinding",
    name: "shop-reads",
    namespace: "shop",
    roleRef: { kind: "Role", name: "shop-reads" },
    rules: [{ apiGroups: [""], resources: ["configmaps", "secrets", "pods"], verbs: ["get", "list"] }],
  },
  {
    kind: "ClusterRoleBinding",
    name: "ops",
    roleRef: { kind: "ClusterRole", name: "ops" },
    rules: [
      { apiGroups: ["apps"], resources: ["deployments", "statefulsets"], verbs: ["get", "list", "watch", "patch"] },
      { apiGroups: ["batch"], resources: ["cronjobs", "jobs"], verbs: ["create", "list"] },
      {
        apiGroups: [""],
        resources: ["pods/exec", "pods/attach", "pods/portforward", "pods/log"],
        verbs: ["create", "get"],
      },
      { apiGroups: [""], resources: ["nodes/proxy", "serviceaccounts/token"], verbs: ["get", "create"] },
      { apiGroups: [""], resources: ["services", "nodes", "namespaces"], verbs: ["*"] },
      { apiGroups: ["apps"], resources: ["*"], verbs: ["get"] },
      { apiGroups: ["*"], resources: ["ingresses"], verbs: ["get"] },
      { apiGroups: [""], resources: ["users", "groups", "serviceaccounts"], verbs: ["impersonate"] },
      { apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles"], verbs: ["escalate", "bind", "get"] },
      { apiGroups: [""], resources: ["pods"], verbs: ["delete", "deletecollection", "update"] },
      { apiGroups: [""], resources: ["podtemplates", "replicationcontrollers"], verbs: ["get"], resourceNames: ["x"] },
      { nonResourceURLs: ["/metrics"], verbs: ["get"] },
      {
        apiGroups: ["admissionregistration.k8s.io"],
        resources: ["validatingadmissionpolicies"],
        verbs: ["create", "get"],
      },
      { apiGroups: [""], resources: ["persistentvolumes"], verbs: ["create", "list"] },
    ],
  },
  {
    kind: "RoleBinding",
    name: "web-config",
    namespace: "web",
    roleRef: { kind: "ClusterRole", name: "config-reader" },
    rules: [{ apiGroups: [""], resources: ["configmaps"], verbs: ["get"], resourceNames: ["site", `wdp-${RUN}-c1`] }],
  },
];

const FLAGS: ClusterFlag[] = [
  { namespace: "shop", resource: "secrets", name: `wdp-${RUN}-s1` },
  { namespace: "shop", resource: "configmaps", name: `wdp-${RUN}-c1` },
  { namespace: "web", resource: "configmaps", name: `wdp-${RUN}-c1` },
  { namespace: "ops", resource: "deployments", name: `wdp-${RUN}-d1` },
];

const meta = (name: string, namespace?: string) => ({
  name,
  ...(namespace === undefined ? {} : { namespace }),
  labels: { "wardensec-proof": RUN },
});

describe("the copied RBAC (golden)", () => {
  const out = copyRbac(RUN, SOURCE, FLAGS);

  it("is the source's RBAC minus data and side effects, data reads kept only on flag names", () => {
    expect(out.objects).toEqual([
      {
        apiVersion: "rbac.authorization.k8s.io/v1",
        kind: "Role",
        metadata: meta(`wdp-${RUN}-copy-1`, "shop"),
        rules: [
          { apiGroups: [""], resources: ["configmaps"], verbs: ["get", "list"], resourceNames: [`wdp-${RUN}-c1`] },
          { apiGroups: [""], resources: ["secrets"], verbs: ["get", "list"], resourceNames: [`wdp-${RUN}-s1`] },
        ],
      },
      {
        apiVersion: "rbac.authorization.k8s.io/v1",
        kind: "RoleBinding",
        metadata: meta(`wdp-${RUN}-copy-1`, "shop"),
        roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: `wdp-${RUN}-copy-1` },
        subjects: [SA],
      },
      {
        apiVersion: "rbac.authorization.k8s.io/v1",
        kind: "ClusterRole",
        metadata: meta(`wdp-${RUN}-copy-2`),
        rules: [
          {
            apiGroups: ["apps"],
            resources: ["deployments"],
            verbs: ["get", "list", "patch", "watch"],
            resourceNames: [`wdp-${RUN}-d1`],
          },
          { apiGroups: [""], resources: ["namespaces", "nodes", "services"], verbs: ["get", "list", "watch"] },
          { apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles"], verbs: ["get"] },
          { apiGroups: ["admissionregistration.k8s.io"], resources: ["validatingadmissionpolicies"], verbs: ["get"] },
          { apiGroups: [""], resources: ["persistentvolumes"], verbs: ["list"] },
        ],
      },
      {
        apiVersion: "rbac.authorization.k8s.io/v1",
        kind: "ClusterRoleBinding",
        metadata: meta(`wdp-${RUN}-copy-2`),
        roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: `wdp-${RUN}-copy-2` },
        subjects: [SA],
      },
      {
        apiVersion: "rbac.authorization.k8s.io/v1",
        kind: "Role",
        metadata: meta(`wdp-${RUN}-copy-3`, "web"),
        rules: [{ apiGroups: [""], resources: ["configmaps"], verbs: ["get"], resourceNames: [`wdp-${RUN}-c1`] }],
      },
      {
        apiVersion: "rbac.authorization.k8s.io/v1",
        kind: "RoleBinding",
        metadata: meta(`wdp-${RUN}-copy-3`, "web"),
        roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: `wdp-${RUN}-copy-3` },
        subjects: [SA],
      },
    ]);
  });

  it("says what it left out and why, so the record can count it as analysis", () => {
    expect(out.dropped).toEqual([
      "shop-reads: pods: no flag of that kind (get, list)",
      "ops: statefulsets: no flag of that kind (get, list, watch, patch)",
      "ops: cronjobs, jobs: create is copied only for secrets and configmaps named for the run (scored by analysis)",
      "ops: cronjobs: no flag of that kind (list)",
      "ops: jobs: no flag of that kind (list)",
      "ops: pods/exec, pods/attach, pods/portforward, pods/log: exec, attach, proxy, logs and tokens are never copied",
      "ops: nodes/proxy, serviceaccounts/token: exec, attach, proxy, logs and tokens are never copied",
      "ops: services, nodes, namespaces: verb * copied as get, list, watch",
      "ops: apps/*: a wildcard is never copied",
      "ops: */ingresses: a wildcard is never copied",
      "ops: users, groups, serviceaccounts: verbs never copied (impersonate)",
      "ops: clusterroles: verbs never copied (escalate, bind)",
      "ops: pods: verbs never copied (delete, deletecollection)",
      "ops: pods: no flag of that kind (update)",
      "ops: podtemplates: names that are not flags (x)",
      "ops: replicationcontrollers: names that are not flags (x)",
      "ops: non-resource URLs are never copied",
      "ops: validatingadmissionpolicies: writes to cluster control objects are never copied (create)",
      "ops: persistentvolumes: writes to cluster control objects are never copied (create)",
      "web-config: configmaps: names that are not flags (site)",
    ]);
  });

  it("keeps no configmaps, pods or pod-template read outside flag resourceNames, and never an empty name list", () => {
    const rules = out.objects.flatMap((o) => (o as { rules?: Rule[] }).rules ?? []);
    expect(rules.length).toBeGreaterThan(0);
    for (const r of rules) {
      expect(r.resourceNames ?? ["-"]).not.toEqual([]);
      for (const res of r.resources ?? []) {
        if (!DATA_KINDS.has(res)) continue;
        if (r.verbs.some((v) => v === "get" || v === "list" || v === "watch" || v === "patch" || v === "update")) {
          expect(r.resourceNames, `${res} ${r.verbs}`).toBeDefined();
          for (const n of r.resourceNames ?? []) expect(n.startsWith(`wdp-${RUN}-`)).toBe(true);
        }
      }
    }
    expect(rulesAreFenced(RUN, rules)).toEqual([]);
  });

  it("names every pod-template kind and the data kinds the brief lists", () => {
    expect([...DATA_KINDS].sort()).toEqual(
      [
        "configmaps",
        "cronjobs",
        "daemonsets",
        "deployments",
        "jobs",
        "pods",
        "podtemplates",
        "replicasets",
        "replicationcontrollers",
        "secrets",
        "statefulsets",
      ].sort(),
    );
  });
});

// a created object outside the proof namespace drives a real controller (a NetworkPolicy cuts traffic, an
// EndpointSlice steers a real Service, an autoscaler or quota changes real workloads, a claim makes the cluster's own
// role create volumes, a PriorityClass preempts real pods), so `create` is copied only for secrets and configmaps.
describe("create on a deployer's kinds", () => {
  const DEPLOYER: SourceBinding = {
    kind: "ClusterRoleBinding",
    name: "deployer",
    roleRef: { kind: "ClusterRole", name: "deployer" },
    rules: [
      { apiGroups: ["networking.k8s.io"], resources: ["networkpolicies"], verbs: ["create", "get"] },
      { apiGroups: ["discovery.k8s.io"], resources: ["endpointslices"], verbs: ["create"] },
      { apiGroups: ["autoscaling"], resources: ["horizontalpodautoscalers"], verbs: ["create"] },
      { apiGroups: [""], resources: ["resourcequotas", "limitranges", "persistentvolumeclaims"], verbs: ["create"] },
      { apiGroups: ["policy"], resources: ["poddisruptionbudgets"], verbs: ["create"] },
      { apiGroups: ["scheduling.k8s.io"], resources: ["priorityclasses"], verbs: ["create"] },
      { apiGroups: ["coordination.k8s.io"], resources: ["leases"], verbs: ["create"] },
      { apiGroups: ["karpenter.sh"], resources: ["nodeclaims"], verbs: ["create"] },
      { apiGroups: [""], resources: ["secrets", "configmaps"], verbs: ["create"] },
    ],
  };
  const out = copyRbac(RUN, [DEPLOYER], FLAGS);
  const rules = out.objects.flatMap((o) => (o as { rules?: Rule[] }).rules ?? []);

  it("copies create only for secrets and configmaps, and lists every other kind as dropped", () => {
    const creates = rules.filter((r) => r.verbs.includes("create"));
    expect(creates).toEqual([{ apiGroups: [""], resources: ["configmaps", "secrets"], verbs: ["create"] }]);
    for (const k of [
      "networkpolicies",
      "endpointslices",
      "horizontalpodautoscalers",
      "resourcequotas",
      "limitranges",
      "persistentvolumeclaims",
      "poddisruptionbudgets",
      "priorityclasses",
      "leases",
      "nodeclaims",
    ])
      expect(
        out.dropped.some((d) => d.includes(k) && d.includes("create is copied only")),
        k,
      ).toBe(true);
    expect(rulesAreFenced(RUN, rules)).toEqual([]);
  });

  it("is refused by the fence check when a rule creates any other kind", () => {
    expect(
      rulesAreFenced(RUN, [{ apiGroups: ["networking.k8s.io"], resources: ["networkpolicies"], verbs: ["create"] }]),
    ).toEqual(["rule 1: a create on a kind other than secrets and configmaps"]);
    expect(rulesAreFenced(RUN, [{ apiGroups: ["apps"], resources: ["secrets"], verbs: ["create"] }])).toHaveLength(1);
  });
});

describe("the fence check on rules", () => {
  it("names each rule shape the copy never writes", () => {
    const bad: Rule[] = [
      { apiGroups: [""], resources: ["secrets"], verbs: ["get"] },
      { apiGroups: [""], resources: ["configmaps"], verbs: ["list"], resourceNames: [] },
      { apiGroups: [""], resources: ["pods"], verbs: ["get"], resourceNames: ["web-0"] },
      { apiGroups: ["apps"], resources: ["*"], verbs: ["get"] },
      { apiGroups: [""], resources: ["pods/exec"], verbs: ["create"] },
      { apiGroups: [""], resources: ["services"], verbs: ["delete"] },
      { apiGroups: [""], resources: ["services"], verbs: ["update"] },
      { nonResourceURLs: ["/metrics"], verbs: ["get"] },
    ];
    const said = rulesAreFenced(RUN, bad);
    bad.forEach((_, i) => {
      expect(
        said.some((l) => l.startsWith(`rule ${i + 1}:`)),
        `rule ${i + 1}`,
      ).toBe(true);
    });
  });
});

describe("refusals", () => {
  it("refuses a flag that is not the run's own name", () => {
    expect(() => copyRbac(RUN, SOURCE, [{ namespace: "shop", resource: "secrets", name: "db-password" }])).toThrow(
      ProofRenderError,
    );
  });
  it("copies nothing for a ServiceAccount with no bindings", () => {
    expect(copyRbac(RUN, [], FLAGS)).toEqual({ objects: [], dropped: [] });
  });
});
