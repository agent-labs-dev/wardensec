import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseAllDocuments } from "yaml";
import { chartValues, readChart, renderChart } from "../src/chart/render.js";
import { admissionLiteral } from "../src/install/kube/admission-generations.js";
import { type KubeObject, type KubeRef, refOf } from "../src/install/kube/client.js";
import { recordedReleaseCommand, releaseCommand } from "../src/release/command.js";
import { memoryIo } from "../src/setup/__fixtures__/acts.js";
import {
  accessReceipts,
  checkEksAccess,
  createEksAccess,
  eksAccessBlockLines,
  eksAccessManifest,
  eksAccessSha256,
  keptInstallId,
  plannedInstallId,
  removeEksAccess,
  updateEksAccess,
} from "../src/setup/eks-access.js";
import { loadTemplate, TEMPLATES, type Template } from "./policy-docs.js";
import { packChart } from "./release/chart-pack.js";

const CHART = fileURLToPath(new URL("../charts/wardensec", import.meta.url));
const chart = readChart(CHART);
// biome-ignore lint/suspicious/noExplicitAny: rendered manifests are walked by path, not by a schema
type D = Record<string, any>;
const values = chartValues(chart) as D;
const rendered = renderChart(chart, values).objects as D[];
const one = (kind: string, name: string): D => {
  const d = rendered.find((o) => o.kind === kind && o.metadata?.name === name);
  if (d === undefined) throw new Error(`${kind} ${name} is not rendered`);
  return d;
};
const podOf = (job: D): D => (job.spec.jobTemplate?.spec?.template ?? job.spec.template).spec;

describe("scanner and live workload placement", () => {
  it("gives the console room above its heap without increasing its scheduling request", () => {
    const console = podOf(one("Deployment", "wardensec-console")).containers[0];
    expect(console.resources).toMatchObject({
      requests: { cpu: "100m", memory: "256Mi" },
      limits: { memory: "1Gi" },
    });
    expect(console.args).toContain("--max-old-space-size=640");
  });

  it("reserves live reader capacity at ordinary priority", () => {
    const lane = one("Deployment", "wardensec-lane").spec.template.spec;
    expect(lane.priorityClassName).toBeUndefined();
    for (const reason of ["not-ready", "unreachable"]) {
      expect(lane.tolerations).toContainEqual({
        key: `node.kubernetes.io/${reason}`,
        operator: "Exists",
        effect: "NoExecute",
        tolerationSeconds: 0,
      });
    }
    expect(lane.containers[0].resources.requests).toMatchObject({ cpu: "500m", memory: "1Gi" });
    expect(() => renderChart(chart, { ...values, nodes: { ...values.nodes, lanePriority: true } })).toThrow(
      "nodes.lanePriority",
    );
    expect(rendered.filter((o) => o.kind === "PriorityClass")).toEqual([]);
    expect(podOf(one("CronJob", "wardensec")).priorityClassName).toBeUndefined();
  });

  it("reserves memory above the observed scanner peak", () => {
    const scan = podOf(one("CronJob", "wardensec"));
    expect(scan.containers[0].resources).toMatchObject({
      requests: { cpu: "400m", memory: "2Gi" },
      limits: { cpu: "1", memory: "2560Mi" },
    });
    expect(2 * 1024 * 1024).toBeGreaterThan(1_748_952);
  });

  it("prefers separate zones for console and egress and allows a survivor to serve", () => {
    for (const name of ["wardensec-console", "wardensec-egress"]) {
      const work = one("Deployment", name).spec;
      expect(work.replicas).toBe(2);
      expect(work.template.spec.topologySpreadConstraints).toContainEqual({
        maxSkew: 1,
        topologyKey: "topology.kubernetes.io/zone",
        whenUnsatisfiable: "ScheduleAnyway",
        labelSelector: { matchLabels: { app: name } },
      });
    }
  });
});

it("exports only the verified chart's namespace, access roles, bindings and admission policies", () => {
  const { tgz, tgzSha256 } = packChart(CHART, 1);
  const manifest = eksAccessManifest(tgz, tgzSha256, "abcdefgh", "1.35");
  const seed = parseAllDocuments(manifest).map((doc) => doc.toJS()) as D[];
  for (const o of [...rendered, ...seed].filter((o) => o.kind === "ValidatingAdmissionPolicy"))
    expect(o.spec, o.metadata.name).not.toHaveProperty("variables");
  expect(seed[0]).toMatchObject({
    kind: "Namespace",
    metadata: {
      name: "wardensec",
      labels: { "wardensec.ai/install-id": "abcdefgh", "pod-security.kubernetes.io/enforce-version": "v1.35" },
    },
  });
  expect([...new Set(seed.map((o) => o.kind))]).toEqual([
    "Namespace",
    "ClusterRole",
    "ClusterRoleBinding",
    "Role",
    "RoleBinding",
    "ValidatingAdmissionPolicy",
    "ValidatingAdmissionPolicyBinding",
  ]);
  expect(() => eksAccessManifest(tgz, "a".repeat(64), "abcdefgh", "1.35")).toThrow("not the release's chart");
});

it("approves the exact install-scoped prefix before allocation, without selecting a physical target", () => {
  const { tgz, tgzSha256 } = packChart(CHART, 1);
  const prefix = "arn:aws:elasticloadbalancing:eu-central-1:111122223333:targetgroup/wardensec-edge-con-abcdefgh/";
  const render = (value: string) =>
    eksAccessManifest(
      tgz,
      tgzSha256,
      "abcdefgh",
      "1.32",
      `registry.invalid/wardensec@sha256:${"1".repeat(64)}`,
      "a".repeat(64),
      undefined,
      value,
    );
  const docs = parseAllDocuments(render(prefix)).map((d) => d.toJS() as D);
  const guard = docs.find((o) => o.kind === "ValidatingAdmissionPolicy" && o.metadata.name === "wardensec-guard");
  expect(admissionLiteral(guard?.spec, "wdConsoleTargetPrefix")).toBe(prefix);
  expect(docs.find((o) => o.kind === "Namespace")?.metadata.annotations).toBeUndefined();
  expect(eksAccessSha256(render(prefix))).not.toBe(eksAccessSha256(render(prefix.replace("abcdefgh", "ijklmnop"))));
});

describe("the cluster administrator's one touch, before approval", () => {
  it.each(["approval", "policy", "binding", "warning", "changed", "partial", "order", "success"])(
    "checks Defend admission before grants: %s",
    async (failure) => {
      const { tgz, tgzSha256 } = packChart(CHART, 1);
      const manifest = eksAccessManifest(
        tgz,
        tgzSha256,
        "abcdefgh",
        "1.35",
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        { account: "111122223333", nodeGroup: "workers" },
      );
      const docs = manifest
        .split("---\n")
        .filter((source) => refOf(parseAllDocuments(source)[0]?.toJS()).name.startsWith("wardensec-defend"));
      expect(docs).toHaveLength(4);
      expect(docs[0]).toContain("111122223333");
      expect(docs[0]).toContain("workers");
      expect(docs[0]).not.toContain("variables:");
      if (failure === "partial") docs.shift();
      if (failure === "order") docs.reverse();
      const text = docs.join("---\n");
      const digest = eksAccessSha256(text);
      const receipts = accessReceipts("/j", "cluster", digest, memoryIo());
      const stored = new Map<string, KubeObject>();
      const guard = "wardensec-defend-guard";
      const result = await createEksAccess(text, digest, receipts, {
        get(ref) {
          const obj = stored.get(ref.kind);
          if (obj && failure === "changed" && ref.kind === "ValidatingAdmissionPolicyBinding")
            return Promise.resolve({ ...obj, spec: { policyName: guard, validationActions: ["Audit"] } });
          return Promise.resolve(obj ?? null);
        },
        createAccessObject(obj) {
          const { kind } = refOf(obj);
          const live = {
            ...obj,
            metadata: { ...(obj.metadata as object), generation: 1, uid: `uid-${kind}` },
            status: { observedGeneration: 1, typeChecking: failure === "warning" ? { expressionWarnings: [{}] } : {} },
          };
          stored.set(kind, live);
          return Promise.resolve(live);
        },
        dryRunApply(probe, mode) {
          expect(mode).toBe("create");
          expect(refOf(probe).kind).toBe("NetworkPolicy");
          return Promise.resolve({
            ok: false,
            why: "refused",
            status: 403,
            reason: "Forbidden",
            fenced: "",
            admission: {
              policy: failure === "policy" ? "other" : guard,
              binding: failure === "binding" ? "other" : guard,
              message:
                failure === "approval"
                  ? "unrelated denial"
                  : "Defend requires the authenticated Kubernetes role for this account.",
            },
          } as const);
        },
      });
      expect(result === null).toBe(failure === "success");
      expect([...stored.keys()].filter((k) => k.startsWith("ClusterRole"))).toEqual(
        failure === "success" ? ["ClusterRole", "ClusterRoleBinding"] : [],
      );
      if (failure === "partial" || failure === "order") {
        expect(result).toContain("incomplete or out of order");
        expect(stored.size).toBe(0);
      }
    },
  );
  const { tgz, tgzSha256 } = packChart(CHART, 1);
  const manifest = eksAccessManifest(tgz, tgzSha256, "abcdefgh", "1.35");
  const objects = parseAllDocuments(manifest).map((doc) => doc.toJS()) as KubeObject[];
  const key = (r: { kind: string; name: string; namespace?: string | null | undefined }) =>
    `${r.kind}/${r.namespace ?? ""}/${r.name}`;
  const cluster = () =>
    new Map(
      objects.map((o) => {
        const m = o.metadata as { name: string; namespace?: string };
        const live = structuredClone(o) as D;
        if (o.kind === "ValidatingAdmissionPolicy") {
          live.metadata.generation = 1;
          live.status = { observedGeneration: 1, typeChecking: {} };
        }
        return [key({ kind: String(o.kind), name: m.name, namespace: m.namespace }), live];
      }),
    );
  const reader = (live: Map<string, KubeObject>) => (ref: KubeRef) => Promise.resolve(live.get(key(ref)) ?? null);

  it("requires one conditional administrator update only when declared contents change, and refuses replacement", async () => {
    const before = objects.find((o) => o.kind === "ValidatingAdmissionPolicyBinding") as D;
    const ref = {
      kind: "ValidatingAdmissionPolicyBinding" as const,
      namespace: null,
      name: before.metadata.name,
      apiVersion: before.apiVersion,
    };
    const old = JSON.stringify(before);
    const next = JSON.stringify({ ...before, spec: { ...before.spec, validationActions: ["Audit"] } });
    const receipts = accessReceipts("/j", "cluster", eksAccessSha256(old), memoryIo());
    receipts.record(ref, "id-1");
    let live = { ...before, metadata: { ...before.metadata, uid: "id-1", resourceVersion: "12" } };
    const read = { get: () => Promise.resolve(live) };
    const check = (source: string, client: Parameters<typeof updateEksAccess>[4]) =>
      updateEksAccess(source, eksAccessSha256(source), old, receipts, client, receipts.version);
    expect(await check(old, read)).toBe("equal");
    expect(await check(next, read)).toBe("different");
    const calls: string[][] = [];
    const admin = {
      ...read,
      replaceAccessObject: (obj: KubeObject, uid: string, rv: string) => {
        calls.push([uid, rv]);
        live = { ...obj, metadata: { ...(obj.metadata as D), uid, resourceVersion: "13" } };
        return Promise.resolve(live);
      },
    };
    expect(await check(next, admin)).toBe("updated");
    expect(await check(next, admin)).toBe("equal");
    live.metadata.uid = "replacement";
    await expect(check(old, admin)).rejects.toThrow("original UID");
    expect(calls).toEqual([["id-1", "12"]]);
  });

  it.each(["Namespace", "Role", "RoleBinding"])(
    "binds %s creation and cleanup to reviewed bytes and recorded UIDs",
    async (kind) => {
      const controller = { namespace: "kube-system", name: "aws-load-balancer-controller" };
      const seeded = eksAccessManifest(
        tgz,
        tgzSha256,
        "abcdefgh",
        "1.35",
        undefined,
        undefined,
        undefined,
        undefined,
        controller,
      );
      const desired = parseAllDocuments(seeded)
        .map((doc) => doc.toJS() as D)
        .find(
          (obj) => obj.kind === kind && (kind === "Namespace" || obj.metadata.namespace === controller.namespace),
        ) as D;
      const name = [kind, desired.metadata.namespace, desired.metadata.name].filter(Boolean).join("/");
      const source = JSON.stringify(desired);
      const digest = eksAccessSha256(source);
      const receipts = accessReceipts("/j", "cluster", digest, memoryIo());
      let live: KubeObject | null = null;
      let writes = 0;
      const client = {
        get: async () => live,
        createAccessObject: () => {
          writes++;
          live = { ...desired, metadata: { ...desired.metadata, uid: "uid-1", resourceVersion: "7" } };
          return Promise.resolve(live);
        },
      };
      expect(await createEksAccess(`${source} `, digest, receipts, client)).toMatch(/digest differs/);
      live = desired;
      expect(await createEksAccess(source, digest, receipts, client)).toContain(`${name} already exists`);
      expect(writes).toBe(0);
      live = null;
      expect(await createEksAccess(source, digest, receipts, client)).toBeNull();
      expect(await createEksAccess(source, digest, receipts, client)).toBeNull();
      expect(writes).toBe(1);
      expect(await checkEksAccess(source, client.get, receipts)).toEqual({ state: "applied" });
      const deleted: string[] = [];
      receipts.offer();
      let uid = "uid-2";
      const remover = {
        get: async () =>
          deleted.length
            ? null
            : { name: desired.metadata.name, uid, version: "9", install: "abcdefgh", part: "wardensec" },
        inventory: async () => [],
        lease: async () => null,
        deleteLease: async () => "absent" as const,
        deleteWithIdentity: (_ref: KubeRef, id: string, version: string) => {
          deleted.push(id, version);
          return Promise.resolve("deleted" as const);
        },
      };
      await expect(removeEksAccess(source, digest, receipts, remover)).rejects.toThrow("was replaced");
      expect(deleted).toEqual([]);
      uid = "uid-1";
      expect(await removeEksAccess(source, digest, receipts, remover)).toEqual([name]);
      expect(deleted).toEqual(["uid-1", "9"]);
    },
  );

  it("stops creation and approval on a type warning for the current policy generation", async () => {
    const object = structuredClone(objects.find((o) => o.kind === "ValidatingAdmissionPolicy")) as D;
    const source = JSON.stringify(object),
      digest = eksAccessSha256(source);
    const receipts = accessReceipts("/j", "cluster", digest, memoryIo());
    let stored: KubeObject | null = null;
    const client = {
      get: async () => stored,
      createAccessObject: () => {
        stored = {
          ...object,
          metadata: { ...object.metadata, uid: "policy-uid", generation: 1 },
          status: {
            observedGeneration: 1,
            typeChecking: {
              expressionWarnings: [{ fieldRef: "spec.validations[0].expression", warning: "type error" }],
            },
          },
        };
        return Promise.resolve(stored);
      },
    };
    expect(await createEksAccess(source, digest, receipts, client)).toContain("no clean type-check");
    expect((await checkEksAccess(source, client.get, receipts)).state).toBe("different");
    const live = (await client.get()) as D;
    live.status = { observedGeneration: 0, typeChecking: {} };
    expect((await checkEksAccess(source, client.get, receipts)).state).toBe("different");
    live.status.observedGeneration = 1;
    expect(await createEksAccess(source, digest, receipts, client)).toBeNull();
  });

  it("cleans namespaced receipts before inventory and keeps the namespace and cluster grants until inventory is clear", async () => {
    const docs = ["Namespace", "Role", "ClusterRole"].map((kind) => objects.find((o) => o.kind === kind) as D);
    const source = docs.map((o) => JSON.stringify(o)).join("\n---\n");
    const digest = eksAccessSha256(source),
      receipts = accessReceipts("/j", "cluster", digest, memoryIo());
    receipts.offer();
    const gone = new Set<string>(),
      calls: string[] = [];
    for (const doc of docs)
      receipts.record(
        {
          kind: doc.kind,
          apiVersion: doc.apiVersion,
          name: doc.metadata.name,
          namespace: doc.metadata.namespace ?? null,
        },
        doc.kind,
      );
    const children = Array.from({ length: 22 }, (_, i) => ({
      kind: "ConfigMap",
      group: "",
      plural: "configmaps",
      name: "extra-" + String(i).padStart(2, "0"),
      uid: "child-" + i,
      version: "1",
      part: null,
      install: null,
    }));
    const keep = (kind: string, group: string, plural: string, name: string, uid: string) => ({
      kind,
      group,
      plural,
      name,
      uid,
      version: "1",
      part: null,
      install: null,
    });
    const defaultSa = keep("ServiceAccount", "", "serviceaccounts", "default", "default-uid");
    const ca = keep("ConfigMap", "", "configmaps", "kube-root-ca.crt", "ca-uid");
    const client = {
      get: async (ref: KubeRef) =>
        gone.has(ref.kind) ? null : { name: ref.name, uid: ref.kind, version: "7", part: null, install: null },
      inventory: () => {
        calls.push("inventory");
        return Promise.resolve(children);
      },
      lease: async () => null,
      deleteLease: async () => "absent" as const,
      deleteWithIdentity: (ref: KubeRef, uid: string, rv: string) => {
        expect([uid, rv]).toEqual([ref.kind, "7"]);
        calls.push(ref.kind);
        gone.add(ref.kind);
        return Promise.resolve("deleted" as const);
      },
    };
    const issue = await removeEksAccess(source, digest, receipts, client).catch((e) => String(e));
    expect(issue).toContain("22 remaining objects");
    expect(issue).toContain("ConfigMap/extra-19");
    expect(issue).toContain("ConfigMap/extra-21");
    expect(issue).toContain("kubectl delete namespace wardensec");
    expect(calls).toEqual(["Role", "inventory"]);
    const defaults = [
      { ...defaultSa, labels: { "example.invalid/owner": "customer" } },
      { ...ca, data: { fixture: "customer-edited" } },
      keep("Event", "", "events", "workload-record", "event-uid"),
      keep("Event", "events.k8s.io", "events", "second-record", "second-event"),
    ];
    children.splice(
      0,
      children.length,
      ...defaults,
      keep("Event", "example.invalid", "events", "workload-record", "event-uid"),
      keep("ServiceAccount", "", "serviceaccounts", "another", "default-uid"),
      keep("ConfigMap", "", "configmaps", "another", "ca-uid"),
      keep("Lease", "coordination.k8s.io", "leases", "held", "lease-uid"),
      keep("Secret", "", "secrets", "default-token-example", "secret-uid"),
    );
    const retry = await removeEksAccess(source, digest, receipts, client).catch((e) => String(e));
    expect(retry).toContain(
      "5 remaining objects: ConfigMap/another, Event.example.invalid/workload-record, Lease.coordination.k8s.io/held, Secret/default-token-example, ServiceAccount/another",
    );
    children.splice(0, children.length, ...defaults);
    await removeEksAccess(source, digest, receipts, client);
    expect(calls).toEqual(["Role", "inventory", "inventory", "inventory", "Namespace", "ClusterRole"]);
  });

  it("lets the plan be approved only when the cluster holds every object as reviewed", async () => {
    expect(await checkEksAccess(manifest, reader(cluster()))).toEqual({ state: "applied" });

    const missing = cluster();
    missing.delete("ClusterRoleBinding//wardensec-reader");
    expect(await checkEksAccess(manifest, reader(missing))).toEqual({
      state: "missing",
      objects: ["ClusterRoleBinding wardensec-reader"],
    });

    const wider = cluster();
    const gate = wider.get("ClusterRole//wardensec-gate") as D;
    gate.rules.push({ apiGroups: ["*"], resources: ["*"], verbs: ["*"] });
    const role = wider.get("Role/wardensec/gate") as D;
    role.rules.push({ apiGroups: [""], resources: ["secrets"], verbs: ["get"] });
    expect(await checkEksAccess(manifest, reader(wider))).toEqual({
      state: "different",
      objects: ["ClusterRole wardensec-gate", "Role wardensec/gate"],
    });

    const drifted = cluster();
    (drifted.get("ValidatingAdmissionPolicy//wardensec-guard") as D).spec.failurePolicy = "Ignore";
    (drifted.get("Namespace//wardensec") as D).metadata.labels["pod-security.kubernetes.io/enforce"] = "privileged";
    expect(await checkEksAccess(manifest, reader(drifted))).toEqual({
      state: "different",
      objects: ["Namespace wardensec", "ValidatingAdmissionPolicy wardensec-guard"],
    });

    const unread = await checkEksAccess(manifest, () => Promise.reject(new Error("forbidden")));
    expect(unread).toEqual({ state: "unread" });

    const lines = eksAccessBlockLines(
      { state: "missing", objects: ["Namespace wardensec", "ClusterRole wardensec-gate"] },
      "/j/eks-access-abcdefgh.yaml",
      eksAccessSha256(manifest),
      "0.4.0-alpha.4",
    );
    expect(lines[0]).toMatch(/^Setup stopped before approval\. /);
    // Root-pinned without --to, which would route the first install to the upgrade review.
    expect(lines).toContain(
      `  ${recordedReleaseCommand("setup", "eks-access", ["--plan-sha", eksAccessSha256(manifest)], "0.4.0-alpha.4")}`,
    );
    expect(lines.at(-1)).toBe(`  ${releaseCommand("setup", "go", [], "0.4.0-alpha.4")}`);
    expect(lines[0]).toContain("2 objects of the cluster access manifest are not in the cluster yet");
    expect(lines.join("\n")).toContain(eksAccessSha256(manifest));
  });

  it("draws the install id once before approval and keeps it for A02", () => {
    const io = memoryIo();
    let draws = 0;
    const draw = () => {
      draws++;
      return "abcd2345";
    };
    expect(keptInstallId("/j", io)).toBeUndefined();
    expect(plannedInstallId("/j", draw, io)).toBe("abcd2345");
    expect(plannedInstallId("/j", () => "zzzzzzzz", io)).toBe("abcd2345");
    expect(keptInstallId("/j", io)).toBe("abcd2345");
    expect(draws).toBe(1);
    expect(() => plannedInstallId("/k", () => "NOT-AN-ID", io)).toThrow("eight characters");
  });
});

describe("the queued preview worker", () => {
  const preview = one("Deployment", "wardensec-preview");
  const scan = one("CronJob", "wardensec");

  it("serves work without creating idle Jobs or replacement Pods on a schedule", () => {
    expect(rendered.filter((o) => o.kind === "CronJob").map((o) => o.metadata.name)).toEqual(["wardensec"]);
    expect(preview.spec.replicas).toBe(1);
    expect(preview.spec.strategy).toEqual({ type: "Recreate" });
  });

  it("is `warden preview` from the one release image, as the scanner's identity and no other", () => {
    const pod = podOf(preview);
    const c = pod.containers[0] as D;
    expect(pod.containers).toHaveLength(1);
    expect(c.image).toBe(values.image.ref);
    expect(c.args.slice(c.args.indexOf("/app/dist/main.js") + 1)).toEqual(["preview", "--watch"]);
    expect(pod.serviceAccountName).toBe(podOf(scan).serviceAccountName);
    expect(pod.automountServiceAccountToken).toBe(false);
    expect([pod.hostNetwork, pod.hostPID, pod.hostIPC]).toEqual([false, false, false]);
    expect(c.securityContext).toMatchObject({
      readOnlyRootFilesystem: true,
      allowPrivilegeEscalation: false,
      privileged: false,
    });
  });

  it("has a memory ceiling of its own, with the heap inside it", () => {
    const c = podOf(preview).containers[0] as D;
    expect(c.resources.limits.memory).toBe("512Mi");
    const heap = Number(/--max-old-space-size=(\d+)/.exec(c.args.join(" "))?.[1]);
    expect(heap).toBeGreaterThan(0);
    expect(heap).toBeLessThan(512);
    // Not the scanner's pod and not the standard lane's: its own limits, not shared ones.
    const lane = one("Deployment", "wardensec-lane").spec.template.spec.containers[0] as D;
    expect(lane.resources.limits.memory).toBe("1Gi");
    expect(c.resources.limits.memory).not.toBe((podOf(scan).containers[0] as D).resources.limits.memory);
  });

  it("mounts the config and the fingerprint key and no sink secret, and never a model or the signer", () => {
    const pod = podOf(preview);
    const secrets = pod.volumes.flatMap((v: D) => (v.secret === undefined ? [] : [v.secret.secretName]));
    expect(secrets).toEqual(["wardensec-secrets"]);
    expect(JSON.stringify(preview)).not.toMatch(/sink|signer|bedrock/i);
  });

  it("is its own pod shape for the network: the lane's egress, no ingress, and the proxy admits it", () => {
    const np = one("NetworkPolicy", "wardensec-preview");
    const lane = one("NetworkPolicy", "wardensec-lane");
    expect(np.spec.podSelector).toEqual({ matchLabels: { app: "wardensec-preview" } });
    expect(np.spec.ingress).toEqual([]);
    expect(np.spec.policyTypes).toEqual(["Ingress", "Egress"]);
    expect(np.spec.egress).toEqual(lane.spec.egress);
    expect(podOf(preview).containers).toHaveLength(1);
    const { app: previewApp } = preview.spec.template.metadata.labels;
    expect(previewApp).toBe("wardensec-preview");
    const egress = one("NetworkPolicy", "wardensec-egress");
    const from = egress.spec.ingress[0].from as D[];
    expect(from.map((f) => (f.podSelector.matchLabels as D).app).sort()).toEqual([
      "wardensec",
      "wardensec-console",
      "wardensec-lane",
      "wardensec-preview",
    ]);
  });

  it("asks service meshes and agents to inject nothing, in every workload's pods", () => {
    const templates = rendered.flatMap((o) =>
      o.kind === "Deployment" ? [o.spec.template] : o.kind === "CronJob" ? [o.spec.jobTemplate.spec.template] : [],
    );
    const labels = templates.map((t: D) => t.metadata.labels as D);
    expect(labels.map((l) => l.app).sort()).toEqual([
      "wardensec",
      "wardensec-console",
      "wardensec-egress",
      "wardensec-lane",
      "wardensec-preview",
    ]);
    for (const t of templates as D[]) {
      expect(t.metadata.labels).toMatchObject({
        "sidecar.istio.io/inject": "false",
        "istio.io/dataplane-mode": "none",
        "admission.datadoghq.com/enabled": "false",
      });
      expect(t.metadata.annotations["linkerd.io/inject"]).toBe("disabled");
      // The opt-out is the only change: a pod still runs one container and no init container.
      expect(t.spec.containers).toHaveLength(1);
      expect(t.spec.initContainers).toBeUndefined();
    }
  });

  it("fits the namespace's quota beside everything else, and adds no role, binding, Lease or account", () => {
    const quota = one("ResourceQuota", "wardensec").spec.hard as D;
    // Five long-running pods, the scan, the preview, and one to spare.
    expect(Number(quota.pods)).toBeGreaterThanOrEqual(5 + 1 + 1);
    const names = (kind: string) => rendered.filter((o) => o.kind === kind).map((o) => o.metadata.name);
    expect(names("ServiceAccount")).not.toContain("wardensec-preview");
    expect(
      names("Role")
        .concat(names("ClusterRole"))
        .filter((n: string) => /preview/.test(n)),
    ).toEqual([]);
    const roleText = JSON.stringify(rendered.filter((o) => o.kind === "Role" || o.kind === "ClusterRole"));
    const previewRules = rendered
      .filter((o) => o.kind === "Role" || o.kind === "ClusterRole")
      .flatMap((o) =>
        (o.rules as D[])
          .filter((rule) => JSON.stringify(rule).includes("preview"))
          .map((rule) => ({ role: o.metadata.name, rule })),
      );
    // Retire's only grants that name it: stop the preview Deployment and the CronJob of the same name.
    expect(previewRules).toEqual([
      {
        role: "retire",
        rule: {
          apiGroups: ["apps"],
          resources: ["deployments/scale"],
          resourceNames: ["wardensec-console", "wardensec-egress", "wardensec-lane", "wardensec-preview"],
          verbs: ["patch"],
        },
      },
      {
        role: "retire",
        rule: {
          apiGroups: ["batch"],
          resources: ["cronjobs"],
          resourceNames: ["wardensec", "wardensec-preview"],
          verbs: ["patch"],
        },
      },
    ]);
    // The lane's Lease is the lane's alone.
    expect(roleText).toMatch(/wardensec-lane/);
  });

  it("is held with the scan when the scan is suspended", () => {
    const suspended = renderChart(chart, { ...values, scan: { ...values.scan, suspended: true } }).objects as D[];
    expect(
      suspended.find((o) => o.metadata.name === "wardensec-preview" && o.kind === "Deployment")?.spec.replicas,
    ).toBe(0);
    expect(suspended.find((o) => o.metadata.name === "wardensec" && o.kind === "CronJob")?.spec.suspend).toBe(true);
  });
});

// (wiring audit 2, A12): the lane mounts Secret wardensec-embers exactly as the scanner does (read-only, optional, at
// the path the config's embersDir names), so LR-02 matches a decoy touch within a cycle; it is the scanner's
// ServiceAccount, the one pod shape the admission guard lets mount that Secret.
describe("the lane's embers mount", () => {
  const lane = one("Deployment", "wardensec-lane").spec.template.spec as D;
  const scan = podOf(one("CronJob", "wardensec"));
  const embersVolume = (pod: D) => (pod.volumes as D[]).find((v) => v.secret?.secretName === "wardensec-embers");
  const mountOf = (pod: D, name: string) => ((pod.containers[0] as D).volumeMounts as D[]).find((m) => m.name === name);

  it("mounts wardensec-embers read-only and optional, where the scanner mounts it", () => {
    const vol = embersVolume(lane);
    expect(vol).toBeDefined();
    expect(vol?.secret).toEqual(embersVolume(scan)?.secret);
    expect(vol?.secret.optional).toBe(true);
    const mount = mountOf(lane, vol?.name as string);
    expect(mount).toEqual({ name: vol?.name, mountPath: "/var/run/secrets/wardensec-embers", readOnly: true });
    expect(mount?.mountPath).toBe(mountOf(scan, embersVolume(scan)?.name as string)?.mountPath);
  });

  it("is the scanner's ServiceAccount, so the admission guard admits the mount", () => {
    expect(lane.serviceAccountName).toBe("wardensec");
    expect(lane.automountServiceAccountToken).toBe(false);
  });
});

// the push step's staged values reach the scanner. ESO syncs the gate-written secret
// `wardensec/<InstallId>/push-staged` into Secret wardensec-push-staged, its two keys the kernel's secret.stage
// targets name, and the scanner CronJob, and no other pod, mounts it read-only and optional where the run reads it.
describe("the push step's staged Secret", () => {
  const scan = one("CronJob", "wardensec");
  const id = values.aws.installId as string;

  it("is synced from the install's push-staged secret into notify_address and webhook_signing_key", () => {
    const es = one("ExternalSecret", "wardensec-push-staged");
    expect(es.spec.target.name).toBe("wardensec-push-staged");
    expect(es.spec.secretStoreRef).toEqual({ name: "wardensec-sm", kind: "SecretStore" });
    expect(es.spec.data).toEqual(
      ["notify_address", "webhook_signing_key"].map((k) => ({
        secretKey: k,
        remoteRef: {
          key: `wardensec/${id}/push-staged`,
          property: k,
          conversionStrategy: "Default",
          decodingStrategy: "None",
          metadataPolicy: "None",
        },
      })),
    );
    expect(es.spec.dataFrom).toBeUndefined();
  });

  it("is mounted read-only and optional into the scanner CronJob at /var/run/secrets/wardensec-push, and no other pod", () => {
    const pod = podOf(scan);
    const volumes = (pod.volumes as D[]).filter((v) => v.secret?.secretName === "wardensec-push-staged");
    expect(volumes).toHaveLength(1);
    expect(volumes[0]?.secret.optional).toBe(true);
    const mounts = (pod.containers as D[]).flatMap((c) =>
      ((c.volumeMounts as D[] | undefined) ?? []).filter((m) => m.name === volumes[0]?.name),
    );
    expect(mounts).toEqual([{ name: "push-staged", mountPath: "/var/run/secrets/wardensec-push", readOnly: true }]);
    const holders = rendered.filter((o) =>
      JSON.stringify(o.spec ?? {}).includes('"secretName":"wardensec-push-staged"'),
    );
    expect(holders.map((o) => `${o.kind} ${o.metadata.name}`)).toEqual(["CronJob wardensec"]);
  });

  it("is a Secret the admission guard admits for the scanner's pod shape only", () => {
    const vap = one("ValidatingAdmissionPolicy", "wardensec-guard");
    const shape = (vap.spec.validations as D[]).find((v) => v.message.includes("pods in wardensec are pinned"));
    expect(shape?.expression).toContain(
      "== 'scanner' ? ['wardensec-secrets', 'wardensec-embers', 'wardensec-push-staged'] : []",
    );
  });
});

describe("the chart's provider secrets", () => {
  const hub = loadTemplate(TEMPLATES.find((t) => t.name === "hub") as Template) as D;
  const initial = new Map<string, D>();
  for (const r of Object.values(hub.Resources as D) as D[]) {
    if (r.Type !== "AWS::SecretsManager::Secret") continue;
    const name = String(r.Properties.Name?.["Fn::Sub"] ?? r.Properties.Name).replace(
      /\$\{InstallId\}/u,
      values.aws.installId as string,
    );
    initial.set(name, r.Properties);
  }

  it("gives every ExternalSecret an initial provider value", () => {
    const external = rendered.filter((o) => o.kind === "ExternalSecret");
    expect(external.map((es) => es.metadata.name).sort()).toEqual([
      "wardensec-embers",
      "wardensec-push-staged",
      "wardensec-secrets",
    ]);
    for (const es of external) {
      const reads = [
        ...((es.spec.data as D[] | undefined) ?? []).map((d) => d.remoteRef as D),
        ...((es.spec.dataFrom as D[] | undefined) ?? []).map((d) => d.extract as D),
      ];
      expect(reads.length, es.metadata.name).toBeGreaterThan(0);
      for (const read of reads) {
        const secret = initial.get(read.key as string);
        expect(secret?.SecretString ?? secret?.GenerateSecretString, read.key).toBeDefined();
        if (read.property !== undefined) {
          expect(JSON.parse(secret?.SecretString as string)).toHaveProperty(read.property as string, "");
        }
      }
      expect(es.spec.target, es.metadata.name).toMatchObject({
        creationPolicy: "Owner",
        deletionPolicy: "Retain",
      });
    }
  });
});

describe("the scan CronJob's entry", () => {
  it("runs the bare entry, which src/cli/dispatch.ts reads as the scheduled Job's (a finished PARTIAL exits 0)", () => {
    const c = podOf(one("CronJob", "wardensec")).containers[0] as D;
    expect(c.args.at(-1)).toBe("/app/dist/main.js");
  });
});
