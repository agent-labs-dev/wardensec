import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";
import { bindings, FakeTransport, meta, policy, roles, SCOPE } from "./__fixtures__/cluster.js";
import { collectKind, type KindSpec, type RunCtx } from "./collect.js";
import {
  bootstrapDefault,
  clusterRoleBindingsSpec,
  clusterRolesSpec,
  EKS_DEFAULT_CLUSTER_ROLES,
  K8S_DEFAULT_CLUSTER_ROLES,
  roleBindingsSpec,
  roleFacts,
  rolesSpec,
  subjectClass,
  wellKnownOperator,
} from "./rbac.js";
import { ByteBudget, DEFAULT_SELF, type K8sItem } from "./types.js";

function ctx(t: FakeTransport, emit: (i: K8sItem) => void): RunCtx {
  return {
    transport: t,
    policy: policy(),
    scope: SCOPE,
    cluster_ca: t.clusterCa,
    self: DEFAULT_SELF,
    budget: new ByteBudget(1 << 30),
    page_limit: 500,
    signal: new AbortController().signal,
    now: () => new Date("2026-09-08T06:00:00Z"),
    emit,
  };
}

describe("subjectClass", () => {
  it("classifies the SA itself, the groups every SA belongs to, and the anonymous/authenticated groups", () => {
    const g = (name: string) => ({ kind: "Group", name });
    expect(subjectClass({ kind: "ServiceAccount", name: "wardensec", namespace: "wardensec" }, DEFAULT_SELF)).toBe(
      "self_sa",
    );
    expect(subjectClass({ kind: "ServiceAccount", name: "wardensec", namespace: "other" }, DEFAULT_SELF)).toBe(
      "serviceaccount",
    );
    expect(subjectClass(g("system:serviceaccounts"), DEFAULT_SELF)).toBe("all_serviceaccounts");
    expect(subjectClass(g("system:serviceaccounts:wardensec"), DEFAULT_SELF)).toBe("self_namespace_serviceaccounts");
    expect(subjectClass(g("system:serviceaccounts:payments"), DEFAULT_SELF)).toBe("namespace_serviceaccounts");
    expect(subjectClass(g("system:authenticated"), DEFAULT_SELF)).toBe("authenticated");
    expect(subjectClass(g("system:unauthenticated"), DEFAULT_SELF)).toBe("unauthenticated");
    expect(subjectClass(g("system:masters"), DEFAULT_SELF)).toBe("masters");
    expect(subjectClass(g("system:nodes"), DEFAULT_SELF)).toBe("system_group");
    expect(subjectClass(g("platform-team"), DEFAULT_SELF)).toBe("group");
    expect(subjectClass({ kind: "User", name: "system:anonymous" }, DEFAULT_SELF)).toBe("anonymous");
    expect(subjectClass({ kind: "User", name: "alice" }, DEFAULT_SELF)).toBe("user");
  });
});

describe("bootstrapDefault", () => {
  const g = (name: string) => ({ kind: "Group", name });
  const u = (name: string) => ({ kind: "User", name });
  const sa = (name: string, namespace = "kube-system") => ({ kind: "ServiceAccount", name, namespace });
  const cr = (name: string) => ({ kind: "ClusterRole", name });

  it("recognizes the exact reconciled shapes: name, ClusterRole and subjects together", () => {
    expect(bootstrapDefault("ClusterRoleBinding", "cluster-admin", cr("cluster-admin"), [g("system:masters")])).toBe(
      true,
    );
    expect(
      bootstrapDefault("ClusterRoleBinding", "system:basic-user", cr("system:basic-user"), [g("system:authenticated")]),
    ).toBe(true);
    expect(
      bootstrapDefault("ClusterRoleBinding", "system:public-info-viewer", cr("system:public-info-viewer"), [
        g("system:unauthenticated"),
        g("system:authenticated"),
      ]),
    ).toBe(true);
    expect(bootstrapDefault("ClusterRoleBinding", "system:node", cr("system:node"), [])).toBe(true);
    expect(
      bootstrapDefault("ClusterRoleBinding", "eks:addon-cluster-admin", cr("cluster-admin"), [u("eks:addon-manager")]),
    ).toBe(true);
    expect(
      bootstrapDefault(
        "ClusterRoleBinding",
        "system:controller:generic-garbage-collector",
        cr("system:controller:generic-garbage-collector"),
        [sa("generic-garbage-collector")],
      ),
    ).toBe(true);
  });

  it("refuses a name alone: a moved roleRef, an extra or renamed subject, a namespaced binding, an unlisted name", () => {
    // P1b: a `system:` name binding cluster-admin to an attacker is graded, not exempt.
    expect(bootstrapDefault("ClusterRoleBinding", "system:evil", cr("cluster-admin"), [u("attacker")])).toBe(false);
    expect(
      bootstrapDefault("ClusterRoleBinding", "system:basic-user", cr("cluster-admin"), [g("system:authenticated")]),
    ).toBe(false);
    expect(
      bootstrapDefault("ClusterRoleBinding", "system:basic-user", cr("system:basic-user"), [
        g("system:authenticated"),
        u("attacker"),
      ]),
    ).toBe(false);
    expect(
      bootstrapDefault("ClusterRoleBinding", "cluster-admin", cr("cluster-admin"), [g("system:masters"), u("x")]),
    ).toBe(false);
    expect(bootstrapDefault("ClusterRoleBinding", "cluster-admin", cr("cluster-admin"), [u("system:masters")])).toBe(
      false,
    );
    expect(
      bootstrapDefault("ClusterRoleBinding", "eks:addon-cluster-admin", cr("cluster-admin"), [
        u("eks:addon-manager"),
        u("x"),
      ]),
    ).toBe(false);
    expect(
      bootstrapDefault("ClusterRoleBinding", "eks:addon-cluster-admin", cr("cluster-admin"), [u("attacker")]),
    ).toBe(false);
    // A controller shape needs a ClusterRole of the same exact default name and its own SA in kube-system.
    expect(
      bootstrapDefault("ClusterRoleBinding", "system:controller:evil", cr("system:controller:evil"), [sa("evil")]),
    ).toBe(false);
    expect(
      bootstrapDefault(
        "ClusterRoleBinding",
        "system:controller:generic-garbage-collector",
        cr("system:controller:generic-garbage-collector"),
        [sa("generic-garbage-collector", "default")],
      ),
    ).toBe(false);
    expect(
      bootstrapDefault("RoleBinding", "system:basic-user", cr("system:basic-user"), [g("system:authenticated")]),
    ).toBe(false);
    expect(bootstrapDefault("ClusterRoleBinding", "eks:whatever", cr("eks:whatever"), [u("eks:whatever")])).toBe(false);
  });

  it("names the platform's exact default ClusterRoles and nothing prefix-shaped", () => {
    expect(K8S_DEFAULT_CLUSTER_ROLES.has("system:controller:generic-garbage-collector")).toBe(true);
    expect(K8S_DEFAULT_CLUSTER_ROLES.has("cluster-admin")).toBe(true);
    expect(K8S_DEFAULT_CLUSTER_ROLES.has("system:evil")).toBe(false);
    expect(K8S_DEFAULT_CLUSTER_ROLES.has("system:controller:evil")).toBe(false);
    expect(EKS_DEFAULT_CLUSTER_ROLES.has("eks:addon-manager")).toBe(true);
    expect(EKS_DEFAULT_CLUSTER_ROLES.has("eks:evil")).toBe(false);
  });
});

describe("roleFacts", () => {
  it("derives the V-012 predicates from rules", () => {
    expect(roleFacts([{ apiGroups: ["*"], resources: ["*"], verbs: ["*"] }])).toEqual({
      wildcard_verbs: true,
      wildcard_resources: true,
      secrets_read: true,
      pods_exec: true,
      escalate: true,
      bind: true,
      impersonate: true,
    });
    expect(roleFacts([{ apiGroups: [""], resources: ["secrets"], verbs: ["list"] }]).secrets_read).toBe(true);
    expect(roleFacts([{ apiGroups: ["apps"], resources: ["secrets"], verbs: ["list"] }]).secrets_read).toBe(false);
    expect(roleFacts([{ apiGroups: [""], resources: ["pods/exec"], verbs: ["create"] }]).pods_exec).toBe(true);
    expect(roleFacts([{ apiGroups: [""], resources: ["pods"], verbs: ["get", "list"] }])).toMatchObject({
      secrets_read: false,
      pods_exec: false,
      escalate: false,
    });
    expect(
      roleFacts([
        { apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles"], verbs: ["escalate", "bind"] },
      ]),
    ).toMatchObject({
      escalate: true,
      bind: true,
      impersonate: false,
    });
  });
});

describe("binding and role collection", () => {
  it("enumerates every ClusterRoleBinding and RoleBinding, Group subjects included, with self-binding facts", async () => {
    const b = bindings();
    const t = new FakeTransport()
      .set("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", b.crbs)
      .set("/apis/rbac.authorization.k8s.io/v1/rolebindings", b.rbs);
    const items: K8sItem[] = [];
    const c = ctx(t, (i) => items.push(i));
    const crb = await collectKind(clusterRoleBindingsSpec, c);
    const rb = await collectKind(roleBindingsSpec, c);
    expect(crb).toMatchObject({ items: 6, exhausted: true, dropped: 0, errors: [] });
    expect(rb).toMatchObject({ items: 2, exhausted: true });
    expect(items).toHaveLength(8);
    const byName = new Map(items.map((i) => [i.untrusted["material.name"], i]));
    expect(byName.get("wardensec-reader")?.material).toMatchObject({
      scope: "Cluster",
      binds_self_sa: true,
      binds_self_via_group: false,
      binds_self: true,
      is_self_binding: true,
      system_named: false,
      bootstrap_default: false,
      role_ref: { kind: "ClusterRole", is_self_reader: true, is_cluster_admin: false },
    });
    // The roleRef identity joins the role record: keyed("<cluster>:<cluster>/ClusterRole/wardensec-reader").
    expect(byName.get("wardensec-reader")?.material.role_ref).toMatchObject({
      name_h: policy().keyring.hash("reference-cluster:reference-cluster/ClusterRole/wardensec-reader"),
    });
    expect(byName.get("all-sas-view")?.material).toMatchObject({
      binds_self_via_group: true,
      binds_self: true,
      subjects: [{ kind: "Group", class: "all_serviceaccounts" }],
    });
    expect(byName.get("ns-sas-admin")?.material).toMatchObject({
      binds_self_via_group: true,
      role_ref: { is_cluster_admin: true },
      subjects: [{ kind: "Group", class: "self_namespace_serviceaccounts" }],
    });
    expect(byName.get("everyone-edit")?.material).toMatchObject({
      binds_authenticated: true,
      binds_self: false,
      system_named: false,
      bootstrap_default: false,
    });
    expect(byName.get("system:basic-user")?.material).toMatchObject({
      binds_authenticated: true,
      system_named: true,
      bootstrap_default: true,
    });
    expect(byName.get("cluster-admin")?.material).toMatchObject({
      binds_masters: true,
      bootstrap_default: true,
      subjects: [{ kind: "Group", class: "masters" }],
    });
    expect(byName.get("wardensec-local")?.material).toMatchObject({
      scope: "Namespace",
      binds_self_sa: true,
      is_self_namespace: true,
      bootstrap_default: false,
      role_ref: {
        kind: "Role",
        name_h: policy().keyring.hash("reference-cluster:reference-cluster/Role/wardensec/wardensec-reader"),
      },
    });
    expect(byName.get("wardensec-local")?.untrusted["material.subjects[0].namespace"]).toBe("wardensec");
    expect(byName.get("all-sas-view")?.untrusted["material.subjects[0].name"]).toBe("system:serviceaccounts");
    for (const i of items) expect(i.asset_class).toBe("identity");
  });

  it("reduces roles to trusted rule facts with resourceNames untrusted", async () => {
    const r = roles();
    const t = new FakeTransport()
      .set("/apis/rbac.authorization.k8s.io/v1/clusterroles", r.crs)
      .set("/apis/rbac.authorization.k8s.io/v1/roles", r.rs);
    const items: K8sItem[] = [];
    const c = ctx(t, (i) => items.push(i));
    await collectKind(clusterRolesSpec, c);
    await collectKind(rolesSpec, c);
    const byId = new Map(items.map((i) => [i.stable_id, i]));
    const reader = byId.get("reference-cluster/ClusterRole/wardensec-reader");
    expect(reader?.material).toMatchObject({
      is_self_reader: true,
      secrets_read: false,
      pods_exec: false,
      wildcard_verbs: false,
      aggregation_rule: false,
      rules_count: 3,
    });
    expect((reader?.material.rules as Record<string, unknown>[] | undefined)?.[0]).toMatchObject({
      api_groups: ["core"],
      verbs: ["get", "list"],
    });
    expect(byId.get("reference-cluster/ClusterRole/cluster-admin")?.material).toMatchObject({
      is_cluster_admin: true,
      is_k8s_default: true,
      is_eks_default: false,
      wildcard_verbs: true,
    });
    expect(reader?.material).toMatchObject({ is_k8s_default: false, is_eks_default: false, is_system: false });
    const sr = byId.get("reference-cluster/ClusterRole/secret-reader");
    expect(sr?.material.secrets_read).toBe(true);
    expect(sr?.untrusted["material.rules[0].resource_names[0]"]).toBe("db-creds");
    expect(byId.get("reference-cluster/Role/wardensec/wardensec-reader")?.material).toMatchObject({
      scope: "Namespace",
      is_self_named: true,
      pods_exec: true,
      is_self_reader: false,
    });
  });

  it("collects a role whose rule set the apiserver serializes as null, and counts nothing as dropped", () => {
    // `rules` is a slice with no omitempty in k8s.io/api/rbac/v1, so an empty rule set is an explicit `null`
    // on every cluster: EKS's own eks:extension-metrics-apiserver and two stock Helm charts do it. A schema admitting only `undefined` dropped all four unread and the receipt called it
    // a field-policy refusal, which is a different subsystem and a different fix.
    const nulled = [
      {
        apiVersion: "rbac.authorization.k8s.io/v1",
        kind: "ClusterRole",
        metadata: meta("empty-by-null"),
        rules: null,
      },
    ];
    const t = new FakeTransport().set("/apis/rbac.authorization.k8s.io/v1/clusterroles", nulled);
    const items: K8sItem[] = [];
    const c = ctx(t, (i) => items.push(i));
    return collectKind(clusterRolesSpec, c).then((stats) => {
      expect(stats.malformed).toBe(0);
      expect(stats.dropped).toBe(0);
      expect(items).toHaveLength(1);
      expect(items[0]?.material).toMatchObject({ rules_count: 0, wildcard_verbs: false, secrets_read: false });
    });
  });

  it("reports a 403 as AccessDenied without emitting anything", async () => {
    const t = new FakeTransport()
      .set("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", bindings().crbs)
      .fault("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", { status: 403 });
    const items: K8sItem[] = [];
    const s = await collectKind(
      clusterRoleBindingsSpec,
      ctx(t, (i) => items.push(i)),
    );
    expect(s).toMatchObject({ capped: "AccessDenied", exhausted: false, items: 0 });
    expect(s.errors).toEqual([
      { api: "k8s:rbac.authorization.k8s.io/v1/clusterrolebindings", code: "Forbidden", count: 1 },
    ]);
    expect(items).toEqual([]);
  });
});

// The operator table keys on the exact ServiceAccount, namespace and name; anything beside it yields nothing.
describe("wellKnownOperator", () => {
  const sa = (namespace: string, name: string) => ({ kind: "ServiceAccount", name, namespace });
  it("names the one operator every subject belongs to, or nothing", () => {
    expect(wellKnownOperator([sa("external-secrets", "external-secrets")])).toBe("external_secrets");
    expect(wellKnownOperator([sa("cert-manager", "cert-manager"), sa("cert-manager", "cert-manager-cainjector")])).toBe(
      "cert_manager",
    );
    expect(wellKnownOperator([sa("monitoring", "kube-state-metrics")])).toBe("kube_state_metrics");
    expect(wellKnownOperator([sa("kube-system", "kube-state-metrics")])).toBe("kube_state_metrics");
    // The operator's ServiceAccount name in a namespace the chart is not installed into earns nothing.
    expect(wellKnownOperator([sa("default", "kube-state-metrics")])).toBeUndefined();
    expect(wellKnownOperator([sa("apps", "kube-state-metrics")])).toBeUndefined();
    expect(wellKnownOperator([sa("argocd", "argocd-application-controller")])).toBe("argocd");
    // The wrong namespace, a second operator, a user beside the operator, or no subject at all.
    expect(wellKnownOperator([sa("default", "external-secrets")])).toBeUndefined();
    expect(wellKnownOperator([sa("argocd", "argocd-server"), sa("keda", "keda-operator")])).toBeUndefined();
    expect(wellKnownOperator([sa("argocd", "argocd-server"), { kind: "User", name: "ops" }])).toBeUndefined();
    expect(wellKnownOperator([{ kind: "Group", name: "system:masters" }])).toBeUndefined();
    expect(wellKnownOperator([])).toBeUndefined();
  });
});

describe("an EKS role that is the platform's only in the shape EKS ships", () => {
  const SHIPPED = [
    { apiGroups: [""], resources: ["configmaps", "secrets"], verbs: ["get", "list", "patch", "watch"] },
    { apiGroups: ["coordination.k8s.io"], resources: ["leases"], verbs: ["create", "get", "list", "watch"] },
    { apiGroups: ["coordination.k8s.io"], resources: ["leases"], verbs: ["update"], resourceNames: ["a-lease"] },
  ];
  const role = (rules: unknown[]) => ({
    apiVersion: "rbac.authorization.k8s.io/v1",
    kind: "ClusterRole",
    metadata: meta("eks:kms-storage-migrator"),
    rules,
  });
  const binding = (subjects: unknown[]) => ({
    apiVersion: "rbac.authorization.k8s.io/v1",
    kind: "ClusterRoleBinding",
    metadata: meta("eks:kms-storage-migrator"),
    roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "eks:kms-storage-migrator" },
    subjects,
  });
  const collected = async <T>(path: string, objects: unknown[], spec: KindSpec<T>) => {
    const items: K8sItem[] = [];
    await collectKind(
      spec,
      ctx(new FakeTransport().set(path, objects), (i) => items.push(i)),
    );
    return items.map((i) => i.volatile);
  };

  it("marks only the two exact Defend grants shipped in the chart", async () => {
    const yaml = readFileSync("charts/wardensec/templates/defend.yaml", "utf8");
    const [role, binding] = yaml
      .split("---")
      .filter((s) => s.includes("name: wardensec-defend\n"))
      .map((s) => parse(s.replaceAll(/\{\{[^}]*\}\}/g, "").replaceAll(/labels: .*/g, "")) as Record<string, unknown>);
    if (!role || !binding) throw new Error("missing Defend manifest");
    const rules = role.rules as Record<string, unknown>[];
    const subjects = binding.subjects as Record<string, unknown>[];
    const grant = (spec: typeof clusterRolesSpec | typeof clusterRoleBindingsSpec, body: Record<string, unknown>) =>
      collected(spec.path, [{ ...body, metadata: meta("wardensec-defend") }], spec as KindSpec<unknown>).then(
        (a) => a[0]?.defend_access_h,
      );
    expect(await grant(clusterRolesSpec, role)).toBeDefined();
    expect(await grant(clusterRoleBindingsSpec, binding)).toBeDefined();
    expect(rules[1]?.verbs).toEqual(["get", "list", "create", "delete"]);
    const policies = (verbs: string[]) => ({ ...role, rules: [rules[0], { ...rules[1], verbs }, rules[2]] });
    // An upgraded install keeps v0.1.0's role until its administrator applies the new one. That is not drift.
    expect(await grant(clusterRolesSpec, policies(["get", "create", "delete"]))).toBeDefined();
    expect(await grant(clusterRolesSpec, policies(["get", "list", "create", "delete", "patch"]))).toBeUndefined();
    expect(await grant(clusterRolesSpec, policies(["get", "list"]))).toBeUndefined();
    for (const change of [
      { rules: [...rules, rules[0]] },
      { rules: [{ ...rules[0], verbs: ["*"] }, ...rules.slice(1)] },
      { aggregationRule: {} },
    ])
      expect(await grant(clusterRolesSpec, { ...role, ...change })).toBeUndefined();
    for (const change of [
      { subjects: [...subjects, ...subjects] },
      { subjects: [{ ...subjects[0], apiGroup: "other" }] },
      { roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "cluster-admin" } },
    ])
      expect(await grant(clusterRoleBindingsSpec, { ...binding, ...change })).toBeUndefined();
  });

  it("marks the role shipped only with exactly its rules, and its binding only to the one subject EKS binds", async () => {
    const ROLES = "/apis/rbac.authorization.k8s.io/v1/clusterroles";
    const BINDINGS = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings";
    expect((await collected(ROLES, [role(SHIPPED)], clusterRolesSpec))[0]?.shipped).toBe(true);
    const wider = [...SHIPPED.slice(0, 2), { apiGroups: [""], resources: ["secrets"], verbs: ["*"] }];
    expect((await collected(ROLES, [role(wider)], clusterRolesSpec))[0]?.shipped).toBeUndefined();
    const own = { kind: "User", name: "eks:kms-storage-migrator", apiGroup: "rbac.authorization.k8s.io" };
    const other = { kind: "ServiceAccount", name: "default", namespace: "payments" };
    expect((await collected(BINDINGS, [binding([own])], clusterRoleBindingsSpec))[0]?.shipped_subjects).toBe(true);
    expect((await collected(BINDINGS, [binding([own, other])], clusterRoleBindingsSpec))[0]?.shipped_subjects).toBe(
      false,
    );
  });
});
