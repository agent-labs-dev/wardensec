import { createHash } from "node:crypto";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { chartValues, readChart, renderChart } from "../../chart/render.js";
import { FIELD_MANAGER, type KubeKind, type KubeObject, refOf } from "../../install/kube/client.js";
import { EXTERNAL_SECRETS, LOAD_BALANCER_CONTROLLER } from "../../install/kube/prerequisites.js";
import { canonicalJson, type Json } from "../../release/canon.js";
import { applyServerDefaults, FakeCluster } from "./__fixtures__/apiserver-defaults.js";
import { ownershipObjectName } from "./ownership-notice.js";
import {
  ADMINISTRATOR_KINDS,
  findUndeclared,
  KUBE_CONTROLLER_WRITES,
  KUBE_SERVER_DEFAULTED,
  KUBE_SERVER_OMITS_FALSE,
  type KubeDryRunInput,
  type KubePlan,
  kubeDryRun,
  kubePlanSha256,
  notServedRefusal,
  undeclaredDetail,
  undeclaredFields,
} from "./plan.js";

// An injected sidecar is
// NOT DECLARED and names the manager; KUBE_SERVER_DEFAULTED fields are not; a conflict surfaces; NOT OURS is listed;
// the plan hash is stable under key order.

type O = Record<string, unknown>;
const CHART = join(fileURLToPath(new URL(".", import.meta.url)), "../../../charts/wardensec");
const chart = readChart(CHART);

function render(): KubeObject[] {
  const v = structuredClone(chartValues(chart)) as O;
  (v.genesis as O).releaseSha256 = "a".repeat(64);
  const lb = (v.console as O).loadBalancer as O;
  lb.targetGroupBinding = true;
  lb.targetGroupArn = "arn:aws:elasticloadbalancing:eu-west-1:111122223333:targetgroup/wd-console/0123456789abcdef";
  return renderChart(chart, v).objects as KubeObject[];
}
const RENDERED = render();
const H = (c: string) => c.repeat(64);

function input(cluster: FakeCluster, rendered: readonly KubeObject[] = RENDERED): KubeDryRunInput {
  return {
    client: cluster,
    rendered,
    namespace: "wardensec",
    cluster_arn: "arn:aws:eks:eu-west-1:111122223333:cluster/prod",
    delivery: "setup",
    release_sha256: H("a"),
    values_sha256: H("b"),
    keeper_values: [{ name: "console.replicas", value_sha256: H("c"), record_ref: null }],
  };
}

const NAMESPACE = RENDERED.find((o) => o.kind === "Namespace") as KubeObject;
const CONSOLE = RENDERED.find((o) => o.kind === "Deployment") as KubeObject;
const withNamespace = (): FakeCluster => {
  const c = new FakeCluster();
  c.put(NAMESPACE);
  for (const obj of RENDERED) {
    if (
      String(obj.kind).startsWith("ValidatingAdmissionPolicy") ||
      ["Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"].includes(String(obj.kind))
    )
      c.put(obj);
  }
  return c;
};
const objectOf = (plan: KubePlan, kind: string, name: string) =>
  plan.objects.find((o) => o.kind === kind && o.name === name);

describe("dry run and apply order", () => {
  it("reads all Defend objects without attempting to create or patch a missing grant or guard", async () => {
    const defend = renderChart(chart, { ...(chartValues(chart) as object), defend: { enabled: true } }).objects.filter(
      (o) => refOf(o).name.startsWith("wardensec-defend"),
    );
    expect(defend).toHaveLength(4);
    for (const missing of [undefined, ...defend]) {
      const cluster = withNamespace();
      for (const object of defend)
        if (object !== missing)
          cluster.put(object, (o) => {
            if (o.kind === "ValidatingAdmissionPolicy") {
              (o.metadata as O).generation = 1;
              o.status = { observedGeneration: 1, typeChecking: {} };
            }
          });
      const r = await kubeDryRun(input(cluster, [...RENDERED, ...defend]));
      expect(r.ok, JSON.stringify(r.ok ? [] : r.refusals)).toBe(!missing);
      expect(cluster.calls.filter((c) => c.includes("wardensec-defend"))).toHaveLength(4);
      expect(r.plan.objects.filter((o) => o.name.startsWith("wardensec-defend")).map((o) => o.kind)).toEqual([
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
        "ClusterRole",
        "ClusterRoleBinding",
      ]);
    }
  });
  it("dry-runs every rendered kind with the fixture's defaults and finds nothing NOT DECLARED", async () => {
    const kinds = new Set(RENDERED.map((o) => o.kind));
    for (const k of ["TargetGroupBinding", "ExternalSecret", "Deployment", "CronJob", "Service"])
      expect(kinds).toContain(k);
    const r = await kubeDryRun(input(withNamespace()));
    expect(r.ok, JSON.stringify(r.ok ? [] : r.refusals)).toBe(true);
    expect(r.plan.objects).toHaveLength(RENDERED.length);
    for (const o of r.plan.objects) {
      expect(o.undeclared).toEqual([]);
      expect(o.dry_run_sha256).toMatch(/^[0-9a-f]{64}$/);
    }
    expect(objectOf(r.plan, "Namespace", "wardensec")?.action).toBe("unchanged");
    expect(objectOf(r.plan, "Deployment", "wardensec-console")?.action).toBe("create");
  });

  it("orders Namespace, images, guard, RBAC, ServiceAccounts, ConfigMaps, NetworkPolicies, Services, TGB, Deployments, CronJobs", async () => {
    const r = await kubeDryRun(input(withNamespace()));
    const seq = r.plan.objects.map((o) => `${o.kind}/${o.name}`);
    const at = (pred: (s: string) => boolean) => seq.findIndex(pred);
    const last = (pred: (s: string) => boolean) => seq.length - 1 - [...seq].reverse().findIndex(pred);
    expect(seq[0]).toBe("Namespace/wardensec");
    expect(last((s) => s.includes("/wardensec-images"))).toBeLessThan(at((s) => s.includes("/wardensec-guard")));
    const chain = [
      (s: string) => s.startsWith("ValidatingAdmissionPolicy"),
      (s: string) => /^(Cluster)?Role/.test(s),
      (s: string) => s.startsWith("ServiceAccount/"),
      (s: string) => s.startsWith("ConfigMap/"),
      (s: string) => s.startsWith("NetworkPolicy/"),
      (s: string) => s.startsWith("Service/"),
      (s: string) => s.startsWith("TargetGroupBinding/"),
      (s: string) => s.startsWith("Deployment/"),
      (s: string) => s.startsWith("CronJob/"),
    ];
    for (let i = 0; i + 1 < chain.length; i++) {
      expect(last(chain[i] as (s: string) => boolean), String(i)).toBeLessThan(
        at(chain[i + 1] as (s: string) => boolean),
      );
    }
    expect(r.plan.objects.map((o) => o.order)).toEqual(seq.map((_, i) => i));
  });

  it("defers a namespaced object's dry run while the Namespace is still to be created, and only then", async () => {
    const fresh = await kubeDryRun(input(new FakeCluster()));
    expect(fresh.ok).toBe(false);
    if (!fresh.ok) expect(fresh.refusals.some((r) => r.detail.includes("administrator-approved manifest"))).toBe(true);
    expect(objectOf(fresh.plan, "Namespace", "wardensec")?.dry_run_sha256).toMatch(/^[0-9a-f]{64}$/);
    const cm = fresh.plan.objects.find((o) => o.kind === "ConfigMap");
    expect(cm?.action).toBe("create");
    expect(cm?.dry_run_sha256).toBeNull();
    // Without the Namespace in the render, a missing namespace is a refusal, not a deferral.
    const noNs = await kubeDryRun(
      input(
        new FakeCluster(),
        RENDERED.filter((o) => o.kind !== "Namespace"),
      ),
    );
    expect(noNs.ok).toBe(false);
  });

  it("refuses a render holding a kind outside the table, or one object twice", async () => {
    const secret = { apiVersion: "v1", kind: "Secret", metadata: { name: "x", namespace: "wardensec" } };
    await expect(kubeDryRun(input(withNamespace(), [...RENDERED, secret]))).rejects.toMatchObject({
      code: "KUBE_UNKNOWN_KIND",
    });
    await expect(kubeDryRun(input(withNamespace(), [...RENDERED, CONSOLE]))).rejects.toMatchObject({
      code: "KUBE_BAD_OBJECT",
    });
  });
});

describe("NOT DECLARED", () => {
  it("an injected sidecar, environment variable and volume are NOT DECLARED and name the manager", async () => {
    const c = withNamespace();
    c.injections.push({
      manager: "mesh-injector",
      mutate: (body) => {
        if (body.kind !== "Deployment") return null;
        const spec = ((body.spec as O).template as O).spec as O;
        const containers = spec.containers as O[];
        (containers[0] as O).env = [...(((containers[0] as O).env as O[]) ?? []), { name: "PROXY", value: "http://x" }];
        containers.push({ name: "sidecar", image: "registry.example/sidecar:1" });
        spec.volumes = [...((spec.volumes as O[]) ?? []), { name: "mesh-certs", emptyDir: {} }];
        const first = JSON.stringify({ name: (containers[0] as O).name });
        return {
          "f:spec": {
            "f:template": {
              "f:spec": {
                "f:containers": {
                  [`k:${first}`]: { "f:env": { 'k:{"name":"PROXY"}': { ".": {}, "f:value": {} } } },
                  'k:{"name":"sidecar"}': { ".": {}, "f:image": {} },
                },
                "f:volumes": { 'k:{"name":"mesh-certs"}': { ".": {} } },
              },
            },
          },
        };
      },
    });
    const r = await kubeDryRun(input(c));
    expect(r.ok).toBe(false);
    if (r.ok) return;
    const dep = objectOf(r.plan, "Deployment", "wardensec-console");
    const name = ((((CONSOLE.spec as O).template as O).spec as O).containers as O[])[0]?.name as string;
    expect(dep?.undeclared).toEqual([
      { path: `spec.template.spec.containers[name="${name}"].env[name="PROXY"]`, manager: "mesh-injector" },
      { path: 'spec.template.spec.containers[name="sidecar"]', manager: "mesh-injector" },
      { path: 'spec.template.spec.volumes[name="mesh-certs"]', manager: "mesh-injector" },
    ]);
    // Every undeclared field is named with its holder and how the holder wrote.
    const held = (path: string) => `${path} held by mesh-injector (Update)`;
    const meshDetail = (dep: string) =>
      `${ownershipObjectName({ kind: "Deployment", namespace: "wardensec", name: dep })}: 3 field(s) NOT DECLARED: ${[
        held(`spec.template.spec.containers[name="${name}"].env[name="PROXY"]`),
        held('spec.template.spec.containers[name="sidecar"]'),
        held('spec.template.spec.volumes[name="mesh-certs"]'),
      ].join("; ")}`;
    expect(r.refusals).toEqual([
      {
        code: "GATE_KUBE_UNDECLARED",
        detail: meshDetail("wardensec-console"),
      },
      // The injection rewrites every Deployment: the egress proxy's, the lane's and the preview's after the console's.
      {
        code: "GATE_KUBE_UNDECLARED",
        detail: meshDetail("wardensec-egress"),
      },
      {
        code: "GATE_KUBE_UNDECLARED",
        detail: meshDetail("wardensec-lane"),
      },
      {
        code: "GATE_KUBE_UNDECLARED",
        detail: meshDetail("wardensec-preview"),
      },
    ]);
  });

  it("a webhook writing a non-default value at a server-defaulted path is NOT DECLARED (review v1-14b)", async () => {
    const c = withNamespace();
    c.injections.push({
      manager: "rogue-webhook",
      mutate: (body) => {
        if (body.kind === "Deployment") {
          const spec = ((body.spec as O).template as O).spec as O;
          spec.schedulerName = "rogue-scheduler";
          spec.dnsPolicy = "Default";
          return { "f:spec": { "f:template": { "f:spec": { "f:schedulerName": {}, "f:dnsPolicy": {} } } } };
        }
        if (body.kind === "ValidatingAdmissionPolicy") {
          ((body.spec as O).matchConstraints as O).objectSelector = { matchLabels: { skip: "yes" } };
          return { "f:spec": { "f:matchConstraints": { "f:objectSelector": {} } } };
        }
        return null;
      },
    });
    const r = await kubeDryRun(input(c));
    expect(r.ok).toBe(false);
    if (r.ok) return;
    const dep = objectOf(r.plan, "Deployment", "wardensec-console");
    expect(dep?.undeclared).toEqual([
      { path: "spec.template.spec.dnsPolicy", manager: "rogue-webhook" },
      { path: "spec.template.spec.schedulerName", manager: "rogue-webhook" },
    ]);
    // These administrator-owned policies receive only GET, so the mutating webhook cannot run on them.
    expect(c.calls.some((call) => call.startsWith("DRYRUN ValidatingAdmissionPolicy"))).toBe(false);
    const original = RENDERED.find((obj) => obj.kind === "ValidatingAdmissionPolicy") as KubeObject;
    const tampered = structuredClone(original);
    ((tampered.spec as O).matchConstraints as O).objectSelector = { matchLabels: { skip: "yes" } };
    c.put(tampered);
    const drift = await kubeDryRun(input(c));
    expect(drift.ok).toBe(false);
    if (!drift.ok)
      expect(drift.refusals.some((ref) => ref.detail.includes("administrator-approved manifest"))).toBe(true);
    expect(r.refusals.every((x) => x.code === "GATE_KUBE_UNDECLARED")).toBe(true);
  });

  it("a declared value changed or dropped by a webhook is NOT DECLARED too", async () => {
    const c = withNamespace();
    c.injections.push({
      manager: "rewriter",
      mutate: (body) => {
        if (body.kind !== "Deployment") return null;
        const ctr = ((((body.spec as O).template as O).spec as O).containers as O[])[0] as O;
        ctr.image = `registry.example/other@sha256:${"0".repeat(64)}`;
        delete (ctr.securityContext as O).readOnlyRootFilesystem;
        return {
          "f:spec": {
            "f:template": {
              "f:spec": { "f:containers": { [`k:${JSON.stringify({ name: ctr.name })}`]: { "f:image": {} } } },
            },
          },
        };
      },
    });
    const r = await kubeDryRun(input(c));
    const paths = objectOf(r.plan, "Deployment", "wardensec-console")?.undeclared.map((u) => u.path) ?? [];
    expect(paths.some((p) => p.endsWith(".image"))).toBe(true);
    expect(paths.some((p) => p.endsWith(".securityContext.readOnlyRootFilesystem"))).toBe(true);
    expect(
      objectOf(r.plan, "Deployment", "wardensec-console")?.undeclared.find((u) => u.path.endsWith(".image"))?.manager,
    ).toContain("rewriter");
  });

  it("keys from the cluster are quoted, never raw, and an unprintable manager is replaced", async () => {
    const c = withNamespace();
    c.injections.push({
      manager: "bad\nmanager",
      mutate: (body) => {
        if (body.kind !== "ConfigMap") return null;
        (body.metadata as O).annotations = { 'x"\n${y}': "1" };
        return { "f:metadata": { "f:annotations": { 'f:x"\n${y}': {} } } };
      },
    });
    const r = await kubeDryRun(input(c));
    const u = r.plan.objects.find((o) => o.kind === "ConfigMap")?.undeclared[0];
    expect(u).toEqual({ path: 'metadata.annotations["x\\"\\n${y}"]', manager: "(unprintable manager)" });
    // The annotation map was not rendered, so each key is reported at its own position, quoted; nothing raw leaks.
    expect(JSON.stringify(r.plan)).not.toContain("\n");
  });

  // Kubernetes never writes a plain boolean's false (a real API server answered so; the envtest steps run it): only the
  // pod's host namespaces may come back without a rendered false. Any other dropped value still stops the plan.
  it("takes a rendered false the server omits only at the pod's host namespaces, and nothing else dropped", () => {
    const dep = RENDERED.find((o) => o.kind === "Deployment") as KubeObject;
    const pod = (o: KubeObject) => ((o.spec as O).template as O).spec as O;
    expect(pod(dep).hostNetwork).toBe(false);
    const res = applyServerDefaults(dep);
    (res.metadata as O).managedFields = [];
    expect(pod(res).hostNetwork).toBeUndefined();
    expect(pod(res).serviceAccount).toBe(pod(dep).serviceAccountName);
    expect(undeclaredFields("Deployment", dep, res)).toEqual([]);
    expect([...KUBE_SERVER_OMITS_FALSE].sort()).toEqual(
      ["spec.jobTemplate.spec.template.spec", "spec.template.spec"].flatMap((p) =>
        ["hostIPC", "hostNetwork", "hostPID"].map((k) => `${p}.${k}`),
      ),
    );
    const dropped = structuredClone(res);
    delete pod(dropped).automountServiceAccountToken;
    expect(undeclaredFields("Deployment", dep, dropped).map((u) => u.path)).toEqual([
      "spec.template.spec.automountServiceAccountToken",
    ]);
    const hostTrue = structuredClone(dep);
    pod(hostTrue).hostNetwork = true;
    expect(undeclaredFields("Deployment", hostTrue, res).map((u) => u.path)).toEqual([
      "spec.template.spec.hostNetwork",
    ]);
    const alias = structuredClone(res);
    pod(alias).serviceAccount = "someone-else";
    expect(undeclaredFields("Deployment", dep, alias).map((u) => u.path)).toEqual([
      "spec.template.spec.serviceAccount",
    ]);
  });

  it("KUBE_SERVER_DEFAULTED is derived from the fixture: no entry is dead, and each one is needed", () => {
    const byKind = new Map<KubeKind, KubeObject[]>();
    for (const o of RENDERED) {
      const k = refOf(o).kind;
      byKind.set(k, [...(byKind.get(k) ?? []), o]);
    }
    const dead: string[] = [];
    for (const [kind, patterns] of Object.entries(KUBE_SERVER_DEFAULTED) as [KubeKind | "*", readonly string[]][]) {
      for (const p of patterns) {
        const without = { ...KUBE_SERVER_DEFAULTED, [kind]: patterns.filter((x) => x !== p) };
        const kinds = kind === "*" ? [...byKind.keys()] : [kind];
        const surfaced = kinds.some((k) =>
          (byKind.get(k) ?? []).some((o) =>
            [false, true].some((existing) => {
              const res = applyServerDefaults(o, existing);
              (res.metadata as O).managedFields = [];
              return undeclaredFields(k, o, res, without).length > 0;
            }),
          ),
        );
        if (!surfaced) dead.push(`${kind}: ${p}`);
      }
    }
    expect(dead, "entries the fixture never produces").toEqual([]);
  });
});

describe("refusals", () => {
  it("a field-manager conflict names the planned creation and keeps the server text private", async () => {
    const c = withNamespace();
    const cm = RENDERED.find((o) => o.kind === "ConfigMap") as KubeObject;
    const r0 = refOf(cm);
    c.refusals.set(`ConfigMap/wardensec/${r0.name}`, {
      ok: false,
      why: "conflict",
      status: 409,
      reason: "Conflict",
      fenced: 'Apply failed with 1 conflict: conflict with "helm": .data.x = "CustomerPrivate-Value-9922-DoNotReturn"',
    });
    const ownershipLog = vi.fn();
    const r = await kubeDryRun({ ...input(c), ownershipLog });
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.refusals).toEqual([
      { code: "GATE_KUBE_REFUSED", detail: `the dry run of ${ownershipObjectName(r0)}: a field manager conflict` },
    ]);
    expect(r.fenced).toEqual([]);
    expect(JSON.stringify(r)).not.toContain('conflict with "helm"');
    expect(JSON.stringify(r)).not.toContain("CustomerPrivate-Value-9922-DoNotReturn");
    expect(ownershipLog).toHaveBeenCalledExactlyOnceWith({ object: r0, attempt: 0, outcome: "create_preview_refused" });
  });

  it("names and logs a create whose preview never came back", async () => {
    const c = withNamespace();
    const row = refOf(RENDERED.find((o) => o.kind === "ConfigMap"));
    const dryRun = c.dryRunApply.bind(c);
    c.dryRunApply = (object, op) =>
      refOf(object).name === row.name ? Promise.reject(new Error("private preview response")) : dryRun(object, op);
    const ownershipLog = vi.fn();
    await expect(kubeDryRun({ ...input(c), ownershipLog })).rejects.toMatchObject({
      refusal: {
        code: "GATE_KUBE_REFUSED",
        detail: `The cluster did not confirm the create dry run. Run warden setup go again. Object ${ownershipObjectName(row)}.`,
      },
    });
    expect(ownershipLog).toHaveBeenCalledExactlyOnceWith({ object: row, attempt: 0, outcome: "create_preview_unread" });
  });

  it("an admission refusal is GATE_KUBE_REFUSED and every object is still dry-run", async () => {
    const c = withNamespace();
    c.refusals.set("Deployment/wardensec/wardensec-console", {
      ok: false,
      why: "refused",
      status: 422,
      reason: "Invalid",
      fenced: "denied by policy",
    });
    const r = await kubeDryRun(input(c));
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.refusals.map((x) => x.code)).toEqual(["GATE_KUBE_REFUSED"]);
    expect(r.refusals[0]?.detail).toBe(`the dry run of ${ownershipObjectName(refOf(CONSOLE))}: refused (422 Invalid)`);
    const writable = RENDERED.filter(
      (obj) =>
        ![
          "ValidatingAdmissionPolicy",
          "ValidatingAdmissionPolicyBinding",
          "Role",
          "RoleBinding",
          "ClusterRole",
          "ClusterRoleBinding",
        ].includes(String(obj.kind)),
    );
    const expected = writable.flatMap((object) => {
      const ref = refOf(object);
      const id = `DRYRUN ${ref.kind}/${ref.namespace ?? ""}/${ref.name}`;
      return ref.kind === "Namespace" || (ref.kind === "Deployment" && ref.name === "wardensec-console")
        ? [id]
        : [id, id];
    });
    expect(c.calls.filter((x) => x.startsWith("DRYRUN")).sort()).toEqual(expected.sort());
  });
});

describe("a cluster without its prerequisites", () => {
  const notServed = {
    ok: false,
    why: "not_served",
    status: 404,
    reason: "NotFound",
    fenced: "404 page not found",
  } as const;
  const unserve = (c: FakeCluster, kinds: readonly string[]) => {
    for (const o of RENDERED.filter((x) => kinds.includes(String(x.kind)))) {
      const r = refOf(o);
      c.refusals.set(`${r.kind}/${r.namespace ?? ""}/${r.name}`, notServed);
    }
  };

  it("names the External Secrets Operator and each unserved SecretStore and ExternalSecret", async () => {
    const c = withNamespace();
    unserve(c, ["SecretStore", "ExternalSecret"]);
    const r = await kubeDryRun(input(c));
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.refusals).toEqual(
      RENDERED.filter(({ kind }) => kind === "SecretStore" || kind === "ExternalSecret")
        .sort(
          (a, b) =>
            Number(b.kind === "SecretStore") - Number(a.kind === "SecretStore") ||
            refOf(a).name.localeCompare(refOf(b).name),
        )
        .map((object) => ({
          code: "GATE_KUBE_PREREQUISITE",
          detail: `${EXTERNAL_SECRETS.sentence} Object ${ownershipObjectName(refOf(object))}.`,
        })),
    );
    expect(r.refusals.map((x) => x.code)).not.toContain("GATE_KUBE_REFUSED");
    expect(r.fenced).toEqual([]);
  });

  it("names the AWS Load Balancer Controller for an unserved TargetGroupBinding, after ESO", async () => {
    const c = withNamespace();
    unserve(c, ["TargetGroupBinding", "ExternalSecret", "SecretStore"]);
    const r = await kubeDryRun(input(c));
    if (r.ok) throw new Error("planned");
    const expected = RENDERED.filter(
      ({ kind }) => kind === "SecretStore" || kind === "ExternalSecret" || kind === "TargetGroupBinding",
    );
    expect(new Set(r.refusals.map((x) => x.detail))).toEqual(
      new Set(
        expected.map(
          (object) =>
            `${object.kind === "TargetGroupBinding" ? LOAD_BALANCER_CONTROLLER.sentence : EXTERNAL_SECRETS.sentence} Object ${ownershipObjectName(refOf(object))}.`,
        ),
      ),
    );
    expect(r.refusals.every((x) => x.code === "GATE_KUBE_PREREQUISITE")).toBe(true);
  });

  it("an unserved kind no prerequisite serves stays GATE_KUBE_REFUSED, in the gate's own words", () => {
    expect(notServedRefusal("CronJob", "dry run", "wardensec")).toEqual({
      code: "GATE_KUBE_REFUSED",
      detail: "the dry run of CronJob wardensec: the cluster does not serve CronJob",
    });
  });
});

describe("live objects", () => {
  it("UNCHANGED when the dry run equals the live object, MODIFY with the changed paths otherwise", async () => {
    const c = withNamespace();
    const [a, b] = RENDERED.filter((o) => o.kind === "ConfigMap") as [KubeObject, KubeObject];
    c.put(a);
    c.put(b, (o) => {
      (o.data as O)[Object.keys(o.data as O)[0] as string] = "older";
    });
    const r = await kubeDryRun(input(c));
    const pa = objectOf(r.plan, "ConfigMap", refOf(a).name);
    const pb = objectOf(r.plan, "ConfigMap", refOf(b).name);
    expect(pa?.action).toBe("unchanged");
    expect(pa).not.toHaveProperty("live_resource_version");
    expect(pb?.action).toBe("modify");
    expect(pb?.changed_paths).toHaveLength(1);
    expect(pb?.changed_paths[0]).toMatch(/^data/);
  });

  it("reads the administrator's roles and bindings without writing them, and refuses any difference", async () => {
    const admin = RENDERED.filter((o) => ADMINISTRATOR_KINDS.has(o.kind as KubeKind));
    expect([...new Set(admin.map((o) => o.kind))].sort()).toEqual([
      "ClusterRole",
      "ClusterRoleBinding",
      "Role",
      "RoleBinding",
      "ValidatingAdmissionPolicyBinding",
    ]);
    const c = withNamespace();
    for (const o of admin) c.put(o);
    const dryRun = c.dryRunApply.bind(c);
    const tried: string[] = [];
    c.dryRunApply = (o, operation) => {
      tried.push(String(o.kind));
      return dryRun(o, operation);
    };
    const same = await kubeDryRun(input(c));
    expect(same.ok, JSON.stringify(same.ok ? [] : same.refusals)).toBe(true);
    for (const o of admin) expect(objectOf(same.plan, String(o.kind), refOf(o).name)?.action).toBe("unchanged");
    expect(tried.filter((k) => ADMINISTRATOR_KINDS.has(k as KubeKind))).toEqual([]);

    const reader = admin.find((o) => o.kind === "ClusterRole" && refOf(o).name === "wardensec-reader") as KubeObject;
    c.put(reader, (o) => {
      (o.rules as O[]).push({ apiGroups: [""], resources: ["secrets"], verbs: ["get"] });
    });
    const binding = admin.find(
      (o) => o.kind === "ClusterRoleBinding" && refOf(o).name === "wardensec-gate",
    ) as KubeObject;
    c.put(binding, (o) => {
      (o.subjects as O[]).push({ apiGroup: "rbac.authorization.k8s.io", kind: "Group", name: "everyone" });
    });
    const wider = await kubeDryRun(input(c));
    expect(wider.ok).toBe(false);
    if (wider.ok) return;
    for (const what of ["ClusterRole wardensec-reader", "ClusterRoleBinding wardensec-gate"]) {
      expect(wider.refusals).toContainEqual({
        code: "GATE_KUBE_REFUSED",
        detail: `${what} differs from the reviewed cluster access manifest; your cluster administrator applies that manifest again`,
      });
    }
    expect(tried.filter((k) => ADMINISTRATOR_KINDS.has(k as KubeKind))).toEqual([]);
  });

  it("lists NOT OURS and counts superseded content-addressed ConfigMaps LEFT IN PLACE", async () => {
    const c = withNamespace();
    const meta = (name: string, managers: string[]) => ({
      name,
      namespace: "wardensec",
      managedFields: managers.map((m) => ({ manager: m, operation: "Apply", fieldsType: "FieldsV1", fieldsV1: {} })),
    });
    c.live.set("ConfigMap/wardensec/someone-else", {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: meta("someone-else", ["kubectl"]),
    });
    c.live.set("ConfigMap/wardensec/wardensec-config-00000000000000aa", {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: meta("wardensec-config-00000000000000aa", [FIELD_MANAGER]),
    });
    c.live.set("ConfigMap/wardensec/lookalike-00000000000000bb", {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: meta("lookalike-00000000000000bb", ["kubectl"]),
    });
    c.live.set("Deployment/wardensec/miner", {
      apiVersion: "apps/v1",
      kind: "Deployment",
      metadata: meta("miner", ["kubectl"]),
    });
    c.live.set("Deployment/other/elsewhere", {
      apiVersion: "apps/v1",
      kind: "Deployment",
      metadata: { ...meta("elsewhere", []), namespace: "other" },
    });
    const r = await kubeDryRun(input(c));
    expect(r.plan.not_ours).toEqual([
      { kind: "ConfigMap", name: "lookalike-00000000000000bb" },
      { kind: "ConfigMap", name: "someone-else" },
      { kind: "Deployment", name: "miner" },
    ]);
    expect(r.plan.left_in_place).toBe(1);
    expect(c.calls.some((x) => x.startsWith("DRYRUN ConfigMap/wardensec/someone-else"))).toBe(false);
  });
});

describe("the plan hash", () => {
  const shuffleKeys = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(shuffleKeys);
    if (typeof v === "object" && v !== null) {
      return Object.fromEntries(
        Object.entries(v)
          .reverse()
          .map(([k, x]) => [k, shuffleKeys(x)]),
      );
    }
    return v;
  };

  it("is SHA-256 of the RFC 8785 plan and stable under key and object order", async () => {
    const a = await kubeDryRun(input(withNamespace()));
    const b = await kubeDryRun(
      input(
        withNamespace(),
        [...RENDERED].reverse().map((o) => shuffleKeys(o) as KubeObject),
      ),
    );
    expect(a.kube_plan_sha256).toBe(
      createHash("sha256")
        .update(canonicalJson(a.plan as unknown as Json))
        .digest("hex"),
    );
    expect(b.kube_plan_sha256).toBe(a.kube_plan_sha256);
    expect(kubePlanSha256(shuffleKeys(a.plan) as KubePlan)).toBe(a.kube_plan_sha256);
  });

  it("moves when a rendered value, the live object or a keeper value moves", async () => {
    const a = await kubeDryRun(input(withNamespace()));
    const changed = RENDERED.map((o) =>
      o.kind === "Service"
        ? { ...o, metadata: { ...(o.metadata as O), labels: { ...((o.metadata as O).labels as O), x: "y" } } }
        : o,
    );
    const b = await kubeDryRun(input(withNamespace(), changed));
    expect(b.kube_plan_sha256).not.toBe(a.kube_plan_sha256);
    const c = withNamespace();
    c.put(CONSOLE);
    expect((await kubeDryRun(input(c))).kube_plan_sha256).not.toBe(a.kube_plan_sha256);
    const k = await kubeDryRun({
      ...input(withNamespace()),
      keeper_values: [{ name: "console.replicas", value_sha256: H("d"), record_ref: null }],
    });
    expect(k.kube_plan_sha256).not.toBe(a.kube_plan_sha256);
  });
});

// The AWS Load Balancer Controller installed and not running: its admission webhooks (failurePolicy Fail) have no pod
// behind them, and the API server refuses the dry run of every object they match, naming the webhook it called.
describe("a load balancer controller installed but not answering", () => {
  const failed = (webhook: string | null, name = webhook ?? "x") =>
    ({
      ok: false,
      why: "webhook_unreachable",
      status: 500,
      reason: "InternalError",
      webhook,
      fenced: `Internal error occurred: failed calling webhook "${name}": failed to call webhook: Post "https://aws-load-balancer-webhook-service.kube-system.svc:443/x?timeout=10s": no endpoints available for service "aws-load-balancer-webhook-service"`,
    }) as const;
  const refuseKind = (c: FakeCluster, kind: string, outcome: ReturnType<typeof failed>) => {
    for (const o of RENDERED.filter((x) => x.kind === kind)) {
      const r = refOf(o);
      c.refusals.set(`${r.kind}/${r.namespace ?? ""}/${r.name}`, outcome);
    }
  };

  for (const [kind, webhook] of [
    ["TargetGroupBinding", "vtargetgroupbinding.elbv2.k8s.aws"],
    ["TargetGroupBinding", "mtargetgroupbinding.elbv2.k8s.aws"],
    ["Service", "mservice.elbv2.k8s.aws"],
  ] as const) {
    it(`a ${kind} the cluster could not admit through ${webhook} is GATE_KUBE_LBC_WEBHOOK_UNREACHABLE, naming it`, async () => {
      const c = withNamespace();
      refuseKind(c, kind, failed(webhook));
      const r = await kubeDryRun(input(c));
      if (r.ok) throw new Error("planned");
      expect(r.refusals).toEqual(
        RENDERED.filter((object) => object.kind === kind).map((object) => ({
          code: "GATE_KUBE_LBC_WEBHOOK_UNREACHABLE",
          detail: `The admission request was refused (500 InternalError) because the AWS Load Balancer Controller did not answer. Object ${ownershipObjectName(refOf(object))}.`,
        })),
      );
      expect(JSON.stringify(r.refusals)).not.toContain(webhook);
      expect(r.fenced).toEqual([]);
    });
  }

  it("a webhook of any other group, or one with no DNS name, stays GATE_KUBE_REFUSED without the server text", async () => {
    for (const outcome of [failed("validate.externalsecret.external-secrets.io"), failed(null, "Not A Name")]) {
      const c = withNamespace();
      refuseKind(c, "TargetGroupBinding", outcome);
      const r = await kubeDryRun(input(c));
      if (r.ok) throw new Error("planned");
      expect(r.refusals).toEqual([
        {
          code: "GATE_KUBE_REFUSED",
          detail: `the dry run of ${ownershipObjectName({ kind: "TargetGroupBinding", namespace: "wardensec", name: "wardensec-console" })}: refused (500 InternalError)`,
        },
      ]);
      expect(r.fenced).toEqual([]);
    }
  });
});

// A controller adds a finalizer (or an owner reference) to the objects it serves. The overlay never declares
// either, so they are controller territory, not a second delivery: the holder must have written by an update, not a
// server-side apply, and either be the controller known for the kind or own nothing but those two fields.
describe("controller metadata", () => {
  const ESO_FINALIZER = "externalsecrets.external-secrets.io/externalsecret-cleanup";
  const finalizerFields = { "f:metadata": { "f:finalizers": { ".": {}, [`v:${JSON.stringify(ESO_FINALIZER)}`]: {} } } };
  const kindOf = (kind: string) => RENDERED.find((o) => o.kind === kind) as KubeObject;
  const addFinalizer =
    (kind: string, fields: O = finalizerFields, extra?: (body: O) => O | null) =>
    (body: O): O | null => {
      if (body.kind !== kind) return null;
      const meta = body.metadata as O;
      meta.finalizers = [ESO_FINALIZER];
      const more = extra?.(body) ?? {};
      return {
        ...fields,
        ...more,
        "f:metadata": { ...(fields["f:metadata"] as O), ...((more["f:metadata"] as O) ?? {}) },
      };
    };
  const planOf = async (
    kind: string,
    inj: { manager: string; operation?: "Apply" | "Update"; mutate: (b: O) => O | null },
  ) => {
    const c = withNamespace();
    c.injections.push(inj);
    const r = await kubeDryRun(input(c));
    const refusals = r.ok ? [] : r.refusals;
    return { r, refusals, undeclared: r.plan.objects.find((o) => o.kind === kind)?.undeclared ?? [] };
  };

  it("the live ExternalSecret (finalizer from external-secrets, status already set aside) passes", () => {
    const es = kindOf("ExternalSecret");
    expect(es).toBeDefined();
    const result = structuredClone(es) as O;
    (result.metadata as O).finalizers = [ESO_FINALIZER];
    result.status = { conditions: [{ type: "Ready", status: "True", reason: "SecretSynced" }] };
    (result.metadata as O).managedFields = [
      {
        manager: "wardensec-gate",
        operation: "Apply",
        fieldsType: "FieldsV1",
        fieldsV1: { "f:metadata": { "f:labels": {} }, "f:spec": { "f:dataFrom": {}, "f:refreshInterval": {} } },
      },
      { manager: "external-secrets", operation: "Update", fieldsType: "FieldsV1", fieldsV1: finalizerFields },
      {
        manager: "external-secrets",
        operation: "Update",
        subresource: "status",
        fieldsType: "FieldsV1",
        fieldsV1: { "f:status": { "f:conditions": {} } },
      },
    ];
    expect(undeclaredFields("ExternalSecret", es, result as KubeObject)).toEqual([]);
  });

  it("an ExternalSecret finalizer written by external-secrets does not stop the plan", async () => {
    const { r, undeclared } = await planOf("ExternalSecret", {
      manager: "external-secrets",
      mutate: addFinalizer("ExternalSecret"),
    });
    expect(r.ok).toBe(true);
    expect(undeclared).toEqual([]);
  });

  it("a stranger's update on finalizers alone passes: finalizers are controller territory", async () => {
    const { r } = await planOf("Deployment", { manager: "some-operator", mutate: addFinalizer("Deployment") });
    expect(r.ok).toBe(true);
  });

  it("owner references from kube-controller-manager and from a stranger's update-only entry pass", async () => {
    const owner = (body: O) => {
      if (body.kind !== "Deployment") return null;
      (body.metadata as O).ownerReferences = [{ apiVersion: "v1", kind: "ConfigMap", name: "x", uid: "u" }];
      return { "f:metadata": { "f:ownerReferences": { 'k:{"uid":"u"}': { ".": {}, "f:name": {} } } } };
    };
    for (const manager of ["kube-controller-manager", "some-operator"]) {
      const { r } = await planOf("Deployment", { manager, mutate: owner });
      expect(r.ok, manager).toBe(true);
    }
  });

  it("a stranger's server-side apply on finalizers is refused, naming the field, the holder and how it wrote", async () => {
    const { r, undeclared, refusals } = await planOf("ExternalSecret", {
      manager: "some-operator",
      operation: "Apply",
      mutate: addFinalizer("ExternalSecret"),
    });
    expect(r.ok).toBe(false);
    expect(undeclared).toEqual([{ path: "metadata.finalizers", manager: "some-operator" }]);
    expect(refusals.every((x) => x.code === "GATE_KUBE_UNDECLARED")).toBe(true);
    expect(refusals[0]?.detail).toMatch(
      /^ExternalSecret wardensec\/wardensec-[a-z-]+ \(fingerprint [0-9a-f]{12}\): 1 field\(s\) NOT DECLARED: metadata\.finalizers held by some-operator \(Apply\)$/,
    );
  });

  it("a stranger's apply on a spec field is refused, naming spec.x", async () => {
    const { undeclared, refusals } = await planOf("ExternalSecret", {
      manager: "some-operator",
      operation: "Apply",
      mutate: (body) => {
        if (body.kind !== "ExternalSecret") return null;
        (body.spec as O).x = 1;
        return { "f:spec": { "f:x": {} } };
      },
    });
    expect(undeclared).toEqual([{ path: "spec.x", manager: "some-operator" }]);
    expect(refusals[0]?.code).toBe("GATE_KUBE_UNDECLARED");
    expect(refusals[0]?.detail).toContain("spec.x held by some-operator (Apply)");
  });

  it("a stranger's update on a spec field is refused, even next to a finalizer", async () => {
    const { undeclared, refusals } = await planOf("ExternalSecret", {
      manager: "some-operator",
      mutate: addFinalizer("ExternalSecret", finalizerFields, (body) => {
        (body.spec as O).x = 1;
        return { "f:spec": { "f:x": {} } };
      }),
    });
    // The manager owns more than the finalizer and is no known controller for the kind: both fields are refused.
    expect(undeclared.map((u) => u.path)).toEqual(["metadata.finalizers", "spec.x"]);
    expect(refusals[0]?.detail).toContain(
      "metadata.finalizers held by some-operator (Update); spec.x held by some-operator (Update)",
    );
  });

  it("the known controller's finalizer passes even when it owns more, and its spec field is still refused", async () => {
    const { undeclared } = await planOf("ExternalSecret", {
      manager: "external-secrets",
      mutate: addFinalizer("ExternalSecret", finalizerFields, (body) => {
        (body.spec as O).x = 1;
        return { "f:spec": { "f:x": {} } };
      }),
    });
    expect(undeclared).toEqual([{ path: "spec.x", manager: "external-secrets" }]);
  });

  it("external-secrets is the known controller for its own group only", async () => {
    const { r, refusals } = await planOf("Deployment", {
      manager: "external-secrets",
      mutate: addFinalizer("Deployment", finalizerFields, (body) => {
        (body.spec as O).paused = true;
        return { "f:spec": { "f:paused": {} } };
      }),
    });
    expect(r.ok).toBe(false);
    expect(refusals[0]?.detail).toContain("metadata.finalizers held by external-secrets (Update)");
  });

  it("a finalizer held by a controller and by a stranger's apply together is refused", () => {
    const es = kindOf("ExternalSecret");
    const result = structuredClone(es) as O;
    (result.metadata as O).finalizers = [ESO_FINALIZER];
    (result.metadata as O).managedFields = [
      { manager: "external-secrets", operation: "Update", fieldsType: "FieldsV1", fieldsV1: finalizerFields },
      { manager: "intruder", operation: "Apply", fieldsType: "FieldsV1", fieldsV1: finalizerFields },
    ];
    expect(undeclaredFields("ExternalSecret", es, result as KubeObject)).toEqual([
      { path: "metadata.finalizers", manager: "external-secrets,intruder" },
    ]);
  });

  it("a finalizer with no field manager recorded, or from a subresource write, is refused", () => {
    const es = kindOf("ExternalSecret");
    const none = structuredClone(es) as O;
    (none.metadata as O).finalizers = [ESO_FINALIZER];
    expect(undeclaredFields("ExternalSecret", es, none as KubeObject)).toEqual([
      { path: "metadata.finalizers", manager: "(no field manager)" },
    ]);
  });

  it("finalizers the render declares are judged as any declared value: a controller's change is refused", () => {
    const es = structuredClone(kindOf("ExternalSecret")) as O;
    (es.metadata as O).finalizers = ["declared/one"];
    const result = structuredClone(es);
    (result.metadata as O).finalizers = ["declared/one", ESO_FINALIZER];
    (result.metadata as O).managedFields = [
      { manager: "external-secrets", operation: "Update", fieldsType: "FieldsV1", fieldsV1: finalizerFields },
    ];
    expect(undeclaredFields("ExternalSecret", es as KubeObject, result as KubeObject).map((u) => u.path)).toEqual([
      "metadata.finalizers[1]",
    ]);
  });

  it("annotations outside a controller's own domain are not excused, even from the known controller", async () => {
    const { undeclared } = await planOf("ExternalSecret", {
      manager: "external-secrets",
      mutate: (body) => {
        if (body.kind !== "ExternalSecret") return null;
        (body.metadata as O).annotations = { "x/y": "1" };
        return { "f:metadata": { "f:annotations": { "f:x/y": {} } } };
      },
    });
    expect(undeclared.map((u) => u.path)).toEqual(['metadata.annotations["x/y"]']);
  });
});

// The AWS Load Balancer Controller writes its checkpoint annotations and its finalizer on a TargetGroupBinding in
// one update under the manager name `controller`. The annotations are its own bookkeeping under its own domain; the
// catalogue (KUBE_CONTROLLER_WRITES) excuses exactly that and nothing else a manager writes on annotations.
describe("controller annotations", () => {
  const kindOf = (kind: string, name?: string) =>
    RENDERED.find((o) => o.kind === kind && (name === undefined || (o.metadata as O).name === name)) as KubeObject;
  const CHECKPOINT = "elbv2.k8s.aws/checkpoint";
  const STAMP = "elbv2.k8s.aws/checkpoint-timestamp";
  const lbcFields = {
    "f:metadata": {
      "f:annotations": { ".": {}, [`f:${CHECKPOINT}`]: {}, [`f:${STAMP}`]: {} },
      "f:finalizers": { ".": {}, 'v:"elbv2.k8s.aws/resources"': {} },
    },
  };
  const gateEntry = (fields: O) => ({
    manager: "wardensec-gate",
    operation: "Apply",
    fieldsType: "FieldsV1",
    fieldsV1: fields,
  });
  const entry = (manager: string, operation: string, fieldsV1: O, subresource?: string) => ({
    manager,
    operation,
    fieldsType: "FieldsV1",
    fieldsV1,
    ...(subresource === undefined ? {} : { subresource }),
  });
  const live = (kind: string, edit: (meta: O, result: O) => void, name?: string) => {
    const rendered = structuredClone(kindOf(kind, name)) as KubeObject;
    const result = structuredClone(rendered) as O;
    edit(result.metadata as O, result);
    return { rendered, result: result as KubeObject };
  };
  const tgb = (annotations: O, managed: unknown[], finalizers: string[] = ["elbv2.k8s.aws/resources"]) =>
    live("TargetGroupBinding", (meta) => {
      meta.annotations = annotations;
      if (finalizers.length > 0) meta.finalizers = finalizers;
      meta.managedFields = managed;
    });
  const bookkeeping = { [CHECKPOINT]: "abc", [STAMP]: "1762155600" };

  it("the live TargetGroupBinding (checkpoint annotations and finalizer by controller, status set aside) passes", () => {
    const { rendered, result } = live("TargetGroupBinding", (meta, r) => {
      meta.annotations = bookkeeping;
      meta.finalizers = ["elbv2.k8s.aws/resources"];
      r.status = { observedGeneration: 1 };
      meta.managedFields = [
        gateEntry({ "f:metadata": { "f:labels": {} }, "f:spec": { "f:targetType": {}, "f:vpcID": {} } }),
        entry("controller", "Update", { "f:status": { "f:observedGeneration": {} } }, "status"),
        entry("controller", "Update", lbcFields),
      ];
    });
    expect(undeclaredFields("TargetGroupBinding", rendered, result)).toEqual([]);
  });

  it("the live NetworkPolicy (finalizer by controller) and Deployment (revision by kube-controller-manager) pass", () => {
    const np = live("NetworkPolicy", (meta) => {
      meta.finalizers = ["networking.k8s.aws/resources"];
      meta.managedFields = [
        gateEntry({ "f:spec": { "f:podSelector": {} } }),
        entry("controller", "Update", {
          "f:metadata": { "f:finalizers": { ".": {}, 'v:"networking.k8s.aws/resources"': {} } },
        }),
      ];
    });
    expect(undeclaredFields("NetworkPolicy", np.rendered, np.result)).toEqual([]);
    const dep = live(
      "Deployment",
      (meta, r) => {
        meta.annotations = { "deployment.kubernetes.io/revision": "1" };
        r.status = { observedGeneration: 1 };
        meta.managedFields = [
          gateEntry({ "f:spec": { "f:replicas": {} } }),
          entry(
            "kube-controller-manager",
            "Update",
            {
              "f:metadata": { "f:annotations": { "f:deployment.kubernetes.io/revision": {} } },
              "f:status": { "f:observedGeneration": {} },
            },
            "status",
          ),
        ];
      },
      "wardensec-console",
    );
    expect(undeclaredFields("Deployment", dep.rendered, dep.result)).toEqual([]);
  });

  it("a controller's key passes next to annotations the render declares", () => {
    const { rendered, result } = tgb({ "x.example/declared": "1", ...bookkeeping }, [
      gateEntry({ "f:metadata": { "f:annotations": { "f:x.example/declared": {} } } }),
      entry("controller", "Update", lbcFields),
    ]);
    (rendered.metadata as O).annotations = { "x.example/declared": "1" };
    expect(undeclaredFields("TargetGroupBinding", rendered, result)).toEqual([]);
  });

  it("a stranger's server-side apply on an elbv2 annotation is refused, naming the key", () => {
    const { rendered, result } = tgb(
      { [CHECKPOINT]: "abc" },
      [entry("intruder", "Apply", { "f:metadata": { "f:annotations": { [`f:${CHECKPOINT}`]: {} } } })],
      [],
    );
    expect(undeclaredFields("TargetGroupBinding", rendered, result)).toEqual([
      { path: `metadata.annotations["${CHECKPOINT}"]`, manager: "intruder" },
    ]);
  });

  it("the controller's Apply of its own key is refused too: only an update is its bookkeeping", () => {
    const { rendered, result } = tgb(
      { [CHECKPOINT]: "abc" },
      [entry("controller", "Apply", { "f:metadata": { "f:annotations": { [`f:${CHECKPOINT}`]: {} } } })],
      [],
    );
    expect(undeclaredFields("TargetGroupBinding", rendered, result).map((u) => u.path)).toEqual([
      `metadata.annotations["${CHECKPOINT}"]`,
    ]);
  });

  it("an annotation held by the controller and a stranger's apply together is refused", () => {
    const annotations = { "f:metadata": { "f:annotations": { [`f:${CHECKPOINT}`]: {} } } };
    const { rendered, result } = tgb(
      { [CHECKPOINT]: "abc" },
      [entry("controller", "Update", annotations), entry("intruder", "Apply", annotations)],
      [],
    );
    expect(undeclaredFields("TargetGroupBinding", rendered, result)).toEqual([
      { path: `metadata.annotations["${CHECKPOINT}"]`, manager: "controller,intruder" },
    ]);
  });

  it("the controller's non-domain annotation is refused, naming the key, and its own keys still pass", () => {
    for (const key of ["wardensec.ai/x", "foo/bar", "elbv2.k8s.aws/other", "elbv2.k8s.aws.evil/checkpoint"]) {
      const { rendered, result } = tgb(
        { ...bookkeeping, [key]: "1" },
        [
          entry("controller", "Update", {
            "f:metadata": { "f:annotations": { [`f:${CHECKPOINT}`]: {}, [`f:${STAMP}`]: {}, [`f:${key}`]: {} } },
          }),
        ],
        [],
      );
      expect(undeclaredFields("TargetGroupBinding", rendered, result), key).toEqual([
        { path: `metadata.annotations["${key}"]`, manager: "controller" },
      ]);
    }
  });

  it("an annotation the render declares is judged as any declared value: the controller's change is refused", () => {
    const { rendered, result } = tgb(
      { [CHECKPOINT]: "changed" },
      [entry("controller", "Update", { "f:metadata": { "f:annotations": { [`f:${CHECKPOINT}`]: {} } } })],
      [],
    );
    (rendered.metadata as O).annotations = { [CHECKPOINT]: "signed" };
    expect(undeclaredFields("TargetGroupBinding", rendered, result).map((u) => u.path)).toEqual([
      `metadata.annotations["${CHECKPOINT}"]`,
    ]);
  });

  it("the controller is the controller for its own kinds only: the same key on a Deployment is refused", () => {
    const { rendered, result } = live(
      "Deployment",
      (meta) => {
        meta.annotations = { [CHECKPOINT]: "abc" };
        meta.managedFields = [
          entry("controller", "Update", { "f:metadata": { "f:annotations": { [`f:${CHECKPOINT}`]: {} } } }),
        ];
      },
      "wardensec-console",
    );
    expect(undeclaredFields("Deployment", rendered, result).map((u) => u.path)).toEqual([
      `metadata.annotations["${CHECKPOINT}"]`,
    ]);
  });

  it("the controller's spec field is refused, next to its passing metadata", () => {
    const { rendered, result } = live("TargetGroupBinding", (meta, r) => {
      meta.annotations = bookkeeping;
      meta.finalizers = ["elbv2.k8s.aws/resources"];
      (r.spec as O).targetType = "instance";
      meta.managedFields = [
        gateEntry({ "f:spec": { "f:vpcID": {} } }),
        entry("controller", "Update", { ...lbcFields, "f:spec": { "f:targetType": {} } }),
      ];
    });
    const spec = (rendered.spec as O).targetType;
    expect(spec).not.toBe("instance");
    expect(undeclaredFields("TargetGroupBinding", rendered, result)).toEqual([
      { path: "spec.targetType", manager: "controller" },
    ]);
  });

  it("the refusal keeps the key-mismatch wording and names the key", () => {
    const { rendered, result } = tgb(
      { "foo/bar": "1" },
      [entry("controller", "Update", { "f:metadata": { "f:annotations": { "f:foo/bar": {} } } })],
      [],
    );
    const found = findUndeclared("TargetGroupBinding", rendered, result);
    expect(undeclaredDetail({ kind: "TargetGroupBinding", name: "wardensec-console" }, found)).toBe(
      'TargetGroupBinding wardensec-console: 1 field(s) NOT DECLARED: metadata.annotations["foo/bar"] held by controller (Update)',
    );
  });

  it("through a dry run: the controller's checkpoint and finalizer do not stop the plan, a stray annotation does", async () => {
    const inject = (annotations: O) => ({
      manager: "controller",
      mutate: (body: O): O | null => {
        if (body.kind !== "TargetGroupBinding") return null;
        const meta = body.metadata as O;
        meta.annotations = annotations;
        meta.finalizers = ["elbv2.k8s.aws/resources"];
        return {
          "f:metadata": {
            "f:annotations": Object.fromEntries(Object.keys(annotations).map((k) => [`f:${k}`, {}])),
            "f:finalizers": { 'v:"elbv2.k8s.aws/resources"': {} },
          },
        };
      },
    });
    const ok = withNamespace();
    ok.injections.push(inject(bookkeeping));
    expect((await kubeDryRun(input(ok))).ok).toBe(true);
    const bad = withNamespace();
    bad.injections.push(inject({ ...bookkeeping, "wardensec.ai/x": "1" }));
    const r = await kubeDryRun(input(bad));
    expect(r.ok).toBe(false);
    const refusals = r.ok ? [] : r.refusals;
    expect(refusals[0]?.code).toBe("GATE_KUBE_UNDECLARED");
    expect(refusals[0]?.detail).toContain('metadata.annotations["wardensec.ai/x"] held by controller (Update)');
    expect(refusals[0]?.detail).not.toContain("checkpoint");
  });
});

describe("the controller-writes catalogue", () => {
  // Written out here, apart from the table: the domain each API group's controller owns.
  const DOMAINS: Record<string, readonly string[]> = {
    "external-secrets.io": ["externalsecrets.external-secrets.io/"],
    "elbv2.k8s.aws": ["elbv2.k8s.aws/"],
    "networking.k8s.io": ["networking.k8s.aws/"],
    "": ["service.k8s.aws/"],
    "*": ["deployment.kubernetes.io/"],
  };
  it("every entry's domain is its group's controller domain, and every annotation key sits under it", () => {
    expect(KUBE_CONTROLLER_WRITES.length).toBeGreaterThan(0);
    for (const c of KUBE_CONTROLLER_WRITES) {
      expect(DOMAINS[c.group], c.group).toContain(c.domain);
      expect(c.domain.endsWith("/"), c.domain).toBe(true);
      expect(c.managers.length, c.group).toBeGreaterThan(0);
      for (const key of c.annotations) expect(key.startsWith(c.domain), key).toBe(true);
    }
  });
  it("no entry owns the gate's domain, and none names the gate as a manager", () => {
    for (const c of KUBE_CONTROLLER_WRITES) {
      expect(c.domain.startsWith("wardensec"), c.domain).toBe(false);
      expect(c.managers).not.toContain("wardensec-gate");
    }
  });
});
