import { createHash } from "node:crypto";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { chartValues, readChart, renderChart } from "../../chart/render.js";
import {
  admissionAccounts,
  declaredImages,
  listOutgoingGeneration,
  setGenerationLiteral,
} from "../../install/kube/admission-generations.js";
import { type KubeObject, refOf } from "../../install/kube/client.js";
import { esoNotReconcilingSentence, lbcNotReconcilingSentence } from "../../install/kube/controllers.js";
import { EXTERNAL_SECRETS } from "../../install/kube/prerequisites.js";
import { lineStdout } from "../../obs/line.js";
import { activeImages, enforceScannerProbe, seedAccess } from "./__fixtures__/admin-access.js";
import { FakeCluster } from "./__fixtures__/apiserver-defaults.js";
import {
  appliedKey,
  kubeApply as applyOnly,
  bucketUnionRecords,
  HandsApplyRequest,
  headKubeApply,
  IMAGES_POLICY,
  type KubeApplyInput,
} from "./apply.js";
import { ownCreatedObjects } from "./ownership.js";
import { ownershipFingerprint, ownershipObjectName } from "./ownership-notice.js";
import { adoptableNewborn, CONTENT_ADDRESSED_CONFIG, type KubeDryRunInput, kubeDryRun } from "./plan.js";

// Against the in-memory cluster of fixture: the hands apply a plan only
// when it hashes to its name, binds the render and is what the cluster still gives; they apply in plan order with no
// retry; a deferred dry run is gated after the Namespace; the images policy is the union of the running and the target
// reference, then narrowed. The real API server runs the same flow in apply.envtest.test.ts.

type O = Record<string, unknown>;

/** The hands' union as the head runs it: the recorded creations are handed over before anything plans again. */
async function kubeApply(input: KubeApplyInput): ReturnType<typeof applyOnly> {
  const result = await applyOnly(input);
  if (result.births?.length && input.client instanceof FakeCluster) {
    const failure = await ownCreatedObjects(input.client, input.plan, input.rendered, result.births, () => undefined);
    if (failure !== null) throw new Error(failure);
  }
  return result;
}
const chart = readChart(join(fileURLToPath(new URL(".", import.meta.url)), "../../../charts/wardensec"));
const REPO = "registry.invalid/wardensec";
const RUNNING = `${REPO}@sha256:${"1".repeat(64)}`;
const TARGET = `${REPO}@sha256:${"2".repeat(64)}`;
function legacyImages(obj: KubeObject): KubeObject {
  const metadata = obj.metadata as { name?: string; annotations?: Record<string, string> };
  if (obj.kind !== "ValidatingAdmissionPolicy" || metadata.name !== "wardensec-images") return obj;
  const copy = structuredClone(obj);
  const meta = copy.metadata as typeof metadata;
  delete meta.annotations?.["wardensec.ai/case-notice-writer"];
  if (Object.keys(meta.annotations ?? {}).length === 0) delete meta.annotations;
  return copy;
}

const H = (c: string) => c.repeat(64);

const generation = (ref: string) => (ref === RUNNING ? H("1") : H("2"));
const predecessors = new WeakMap<FakeCluster, { sha256: string; image: string }>();
function seeded(ref = TARGET, writer = false) {
  const cluster = new FakeCluster();
  seedAccess(cluster, render(ref, writer));
  enforceScannerProbe(cluster);
  return cluster;
}
function render(ref: string, writer = false): KubeObject[] {
  const v = structuredClone(chartValues(chart)) as O;
  (v.image as O).ref = ref;
  (v.genesis as O).releaseSha256 = generation(ref);
  (v.admission as O).allowedImageRefsBySa = {
    wardensec: [ref],
    "wardensec-console": [ref],
    "wardensec-egress": [ref],
  };
  const objects = renderChart(chart, v).objects as KubeObject[];
  return writer ? objects : objects.map(legacyImages);
}

function dryInput(cluster: FakeCluster, rendered: readonly KubeObject[]): KubeDryRunInput {
  return {
    client: cluster,
    rendered,
    namespace: "wardensec",
    cluster_arn: "arn:aws:eks:eu-west-1:111122223333:cluster/prod",
    delivery: "setup",
    release_sha256:
      (rendered.find((o) => o.kind === "Namespace")?.metadata as { annotations?: Record<string, string> })
        ?.annotations?.["wardensec.ai/current-generation"] ?? H("a"),
    ...(predecessors.has(cluster)
      ? {
          previousRelease: predecessors.get(cluster)?.sha256 as string,
          predecessorRef: predecessors.get(cluster)?.image as string,
        }
      : {}),
    values_sha256: H("b"),
    keeper_values: [],
  };
}

async function planned(cluster: FakeCluster, rendered: readonly KubeObject[]) {
  const r = await kubeDryRun(dryInput(cluster, rendered));
  if (!r.ok) throw new Error(JSON.stringify(r.refusals));
  return r;
}

const applyInput = (
  cluster: FakeCluster,
  rendered: readonly KubeObject[],
  p: { plan: KubeApplyInput["plan"]; kube_plan_sha256: string },
  phase: "union" | "narrow" = "union",
): KubeApplyInput => ({
  ...dryInput(cluster, rendered),
  client: cluster,
  scannerWorkloads: async () => ({ jobs: [], pods: [], replicaSets: [] }),
  ...p,
  phase,
});

const writes = (c: FakeCluster) => c.calls.filter((x) => x.startsWith("APPLY "));
const imagesOf = (c: FakeCluster) => activeImages(c);

describe("union on a fresh cluster", () => {
  it("refuses an administrator role replaced under the same name after the first-install dry run", async () => {
    const cluster = seeded();
    const rendered = render(TARGET);
    const role = rendered.find((object) => object.kind === "Role" && (object.metadata as O).name === "gate");
    if (!role) throw new Error("missing Gate role in fixture");
    const review = await planned(cluster, rendered);
    expect(review.plan.objects.find((o) => o.kind === "Role" && o.name === "gate")).toMatchObject({
      action: "unchanged",
      live_uid: "11111111-1111-4111-8111-111111111111",
    });
    cluster.put(role, (current) => {
      (current.metadata as O).uid = "22222222-2222-4222-8222-222222222222";
    });
    const result = await kubeApply(applyInput(cluster, rendered, review));
    expect(result).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_KUBE_PLAN_FOREIGN", detail: "Role wardensec/gate UID differs from the approved plan." }],
    });
    expect(writes(cluster)).toEqual([]);
  });

  it("names the observed UID when an object approved for creation is present at final review", async () => {
    const cluster = seeded();
    const rendered = render(TARGET);
    const review = await planned(cluster, rendered);
    const row = review.plan.objects.find((item) => item.kind === "ConfigMap" && item.action === "create");
    if (!row) throw new Error("missing ConfigMap create in fixture");
    const object = rendered.find((item) => item.kind === row.kind && refOf(item).name === row.name);
    if (!object) throw new Error("missing rendered object");
    cluster.put(object);
    const held = await cluster.get(refOf(object));
    const observed = (held?.metadata as { uid?: string } | undefined)?.uid;
    if (!observed) throw new Error("missing fixture UID");
    const ownershipLog = vi.fn();
    const result = await kubeApply({ ...applyInput(cluster, rendered, review), ownershipLog });
    expect(result).toMatchObject({
      ok: false,
      refusals: [
        {
          code: "GATE_KUBE_PLAN_FOREIGN",
          detail: `${ownershipObjectName(row)} already exists. Observed UID ${observed}. The approved plan expected no object. Run warden setup go again.`,
        },
      ],
    });
    expect(ownershipLog).toHaveBeenCalledExactlyOnceWith({
      object: expect.objectContaining({ kind: row.kind, name: row.name, namespace: row.namespace }),
      attempt: 0,
      outcome: "create_already_exists",
    });
    expect(writes(cluster)).toEqual([]);
  });

  it("cannot update a name taken after the final Create dry run", async () => {
    const cluster = seeded();
    const rendered = render(TARGET);
    const review = await planned(cluster, rendered);
    const row = review.plan.objects.find((item) => item.kind === "ConfigMap" && item.action === "create");
    if (!row) throw new Error("missing ConfigMap create in fixture");
    const create = cluster.create.bind(cluster);
    cluster.create = (object) => {
      if (refOf(object).name === row.name)
        cluster.put(object, (held) => {
          held.data = { occupant: "untouched" };
        });
      return create(object);
    };
    const ownershipLog = vi.fn();
    const result = await kubeApply({ ...applyInput(cluster, rendered, review), ownershipLog });
    expect(result).toMatchObject({
      ok: false,
      refusals: [
        {
          detail: `ConfigMap ${row.namespace}/${row.name} (fingerprint ${ownershipFingerprint(row)}) already exists. Run warden setup go again.`,
        },
      ],
    });
    expect(ownershipLog).toHaveBeenCalledExactlyOnceWith({
      object: { apiVersion: "v1", kind: row.kind, namespace: row.namespace, name: row.name },
      attempt: 1,
      outcome: "create_already_exists",
    });
    expect(
      (await cluster.get({ apiVersion: "v1", kind: "ConfigMap", namespace: row.namespace, name: row.name }))?.data,
    ).toEqual({ occupant: "untouched" });
    expect(result.applied.some((item) => item.name === row.name)).toBe(false);
  });

  it.each([
    ["create_preview_refused", "preview refused"],
    ["create_preview_unread", "preview unavailable"],
    ["create_ownership_unproved", "ownership unproved"],
    ["create_write_refused", "write refused"],
    ["create_write_unconfirmed", "write unavailable"],
    ["create_readback_unproved", "readback unproved"],
  ] as const)("logs %s once for a create that stops after the final plan", async (outcome, mode) => {
    const cluster = seeded();
    const rendered = render(TARGET);
    const review = await planned(cluster, rendered);
    const row = review.plan.objects.find((item) => item.kind === "ConfigMap" && item.action === "create");
    if (!row) throw new Error("missing ConfigMap create in fixture");
    const target = (object: KubeObject) => object.kind === row.kind && refOf(object).name === row.name;
    const dryRun = cluster.dryRunApply.bind(cluster);
    const create = cluster.create.bind(cluster);
    const refused = { ok: false, why: "refused", status: 422, reason: "Invalid", fenced: "" } as const;
    let previews = 0;
    cluster.dryRunApply = async (object, operation) => {
      if (target(object) && operation === "create" && ++previews === 2) {
        if (mode === "preview refused") return refused;
        if (mode === "preview unavailable") throw new Error("upstream dry run canary");
      }
      const answer = await dryRun(object, operation);
      if (answer.ok && target(object) && previews === 2 && mode === "ownership unproved" && operation === "apply")
        (answer.object.metadata as O).managedFields = [];
      return answer;
    };
    cluster.create = async (object) => {
      if (target(object)) {
        if (mode === "write refused") return refused;
        if (mode === "write unavailable") throw new Error("upstream write canary");
      }
      const answer = await create(object);
      if (answer.ok && target(object) && mode === "readback unproved") delete (answer.object.metadata as O).uid;
      return answer;
    };
    const ownershipLog = vi.fn();
    const result = await kubeApply({ ...applyInput(cluster, rendered, review), ownershipLog });
    if (result.ok) throw new Error("the fixture did not stop on the protected create");
    expect(result.refusals[0]?.detail).toContain(ownershipObjectName(row));
    expect(result.refusals[0]?.detail).not.toContain("canary");
    expect(ownershipLog).toHaveBeenCalledExactlyOnceWith({
      object: { apiVersion: "v1", kind: row.kind, namespace: row.namespace, name: row.name },
      outcome,
      attempt: 1,
    });
  });

  it.each([
    ["Deployment", "adopt"],
    ["ConfigMap", "refuse"],
  ] as const)("plans an unjournaled %s with the scanner policy still pending: %s", async (kind, outcome) => {
    const cluster = seeded();
    const rendered = render(TARGET);
    // The content-addressed ConfigMaps are never adopted; a workload is, bound to its UID.
    const object = rendered.find(
      (o) => o.kind === kind && (kind !== "ConfigMap" || CONTENT_ADDRESSED_CONFIG.test(refOf(o).name)),
    );
    if (!object) throw new Error(`missing ${kind}`);
    expect(adoptableNewborn(refOf(object))).toBe(outcome === "adopt");
    const created = await cluster.create(object);
    if (!created.ok) throw new Error("fixture create failed");
    const uid = (created.object.metadata as O).uid;
    const ownershipLog = vi.fn();
    const found = await kubeDryRun({ ...dryInput(cluster, rendered), ownershipLog });
    if (outcome === "adopt") {
      if (!found.ok) throw new Error(JSON.stringify(found.refusals));
      expect(found.plan.objects.find((o) => o.kind === kind && o.name === refOf(object).name)).toMatchObject({
        action: "adopt",
        live_uid: uid,
      });
      return;
    }
    expect(found.ok).toBe(false);
    if (found.ok) return;
    const notice = found.refusals.find(({ detail }) => detail.includes("unfinished creation ownership"));
    expect(ownershipLog).toHaveBeenCalledWith({ object: refOf(object), attempt: 0, outcome: "create_receipt_missing" });
    expect(notice?.detail).toContain(String(uid));
    expect(notice?.detail).toContain("kubectl delete --raw");
    expect(notice?.detail).toContain("Then run warden setup go again.");
  });

  it("offers an unjournaled create for adoption bound to its UID and hands over only that object", async () => {
    const cluster = seeded();
    const rendered = render(TARGET);
    const config = rendered.find((object) => object.kind === "Service");
    if (!config) throw new Error("missing Service");
    const created = await cluster.create(config);
    if (!created.ok) throw new Error("fixture create failed");
    const uid = (created.object.metadata as O).uid;
    const review = await planned(cluster, rendered);
    const row = review.plan.objects.find((object) => object.kind === "Service" && object.name === refOf(config).name);
    expect(row).toMatchObject({ action: "adopt", live_uid: uid, creation_fields_sha256: expect.any(String) });
    const result = await kubeApply(applyInput(cluster, rendered, review));
    expect(result.ok).toBe(true);
    expect(result.births).toContainEqual(expect.objectContaining({ name: refOf(config).name, uid }));
    expect(result.applied.some((item) => item.kind === "Service" && item.name === refOf(config).name)).toBe(false);
    const births = result.births ?? [];
    const log = vi.fn();
    expect(await ownCreatedObjects(cluster, review.plan, rendered, births, log)).toBeNull();
    const owned = (await cluster.get(refOf(config)))?.metadata as O;
    expect(owned.uid).toBe(uid);
    expect((owned.managedFields as O[]).some((entry) => entry.operation === "Apply")).toBe(true);
    const other = births.map((birth) => ({ ...birth, uid: "33333333-3333-4333-8333-333333333333" }));
    expect(await ownCreatedObjects(cluster, review.plan, rendered, other, log)).toContain(
      "is not an approved creation",
    );
  });

  it("refuses an approved adoption when the object's UID changed before the apply", async () => {
    const cluster = seeded();
    const rendered = render(TARGET);
    const config = rendered.find((object) => object.kind === "Service");
    if (!config) throw new Error("missing Service");
    const created = await cluster.create(config);
    if (!created.ok) throw new Error("fixture create failed");
    const review = await planned(cluster, rendered);
    const replaced = structuredClone(created.object);
    (replaced.metadata as O).uid = "44444444-4444-4444-8444-444444444444";
    cluster.put(config, (body) => Object.assign(body, replaced), String((replaced.metadata as O).resourceVersion));
    const result = await kubeApply(applyInput(cluster, rendered, review));
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.births ?? []).toEqual([]);
    expect(result.refusals[0]?.detail).toContain("UID differs from the approved plan");
  });

  it("refuses an approved adoption whose ownership proof changes at the adopt step", async () => {
    const cluster = seeded();
    const rendered = render(TARGET);
    const config = rendered.find((object) => object.kind === "Service");
    if (!config) throw new Error("missing Service");
    const created = await cluster.create(config);
    if (!created.ok) throw new Error("fixture create failed");
    const review = await planned(cluster, rendered);
    const dryRun = cluster.dryRunApply.bind(cluster);
    let claims = 0;
    cluster.dryRunApply = async (object, operation) => {
      const answer = await dryRun(object, operation);
      if (operation === "claim" && ++claims === 2 && answer.ok)
        (answer.object.metadata as O).uid = "44444444-4444-4444-8444-444444444444";
      return answer;
    };
    const ownershipLog = vi.fn();
    const result = await kubeApply({ ...applyInput(cluster, rendered, review), ownershipLog });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect((result.births ?? []).some((birth) => birth.kind === "Service" && birth.name === refOf(config).name)).toBe(
      false,
    );
    expect(result.refusals[0]?.detail).toContain(`approved adoption of UID ${(created.object.metadata as O).uid}`);
    expect(ownershipLog).toHaveBeenCalledWith(expect.objectContaining({ outcome: "handoff_unapproved" }));
  });

  it("refuses a Modify when the reviewed version changes before the write", async () => {
    const cluster = seeded();
    const rendered = render(TARGET);
    expect((await kubeApply(applyInput(cluster, rendered, await planned(cluster, rendered)))).ok).toBe(true);
    const deployment = rendered.find((object) => object.kind === "Deployment");
    if (!deployment) throw new Error("missing Deployment in fixture");
    const ref = refOf(deployment);
    const before = await cluster.get(ref);
    if (!before) throw new Error("missing stored Deployment");
    const version = (before.metadata as O).resourceVersion;
    (deployment.spec as O).replicas = 9;
    const review = await planned(cluster, rendered);
    expect(review.plan.objects).toContainEqual(expect.objectContaining({ name: ref.name, action: "modify" }));
    let sentVersion: unknown;
    const apply = cluster.apply.bind(cluster);
    cluster.apply = (object, create) => {
      if (refOf(object).name === ref.name) {
        sentVersion = (object.metadata as O).resourceVersion;
        cluster.put(
          before as KubeObject,
          (held) => {
            (held.spec as O).replicas = 7;
          },
          "999",
        );
      }
      return apply(object, create);
    };
    const result = await kubeApply(applyInput(cluster, rendered, review));
    expect(sentVersion).toBe(version);
    expect(result).toMatchObject({
      ok: false,
      refusals: [{ detail: expect.stringContaining(`Deployment ${ref.name} changed after the final review`) }],
    });
    expect((await cluster.get(ref))?.spec).toMatchObject({ replicas: 7 });
  });

  it("keeps more than 256 acknowledged writes when an unexpected apply exception stops the pass", async () => {
    const c = seeded();
    const namespace = render(TARGET).find((o) => o.kind === "Namespace");
    if (!namespace) throw new Error("fixture has no administrator namespace");
    const rendered: KubeObject[] = [
      namespace,
      ...Array.from({ length: 260 }, (_, i) => ({
        apiVersion: "v1",
        kind: "ConfigMap",
        metadata: { name: `item-${String(i).padStart(3, "0")}`, namespace: "wardensec" },
      })),
    ];
    const p = await planned(c, rendered);
    const apply = c.apply.bind(c);
    c.apply = (obj, create) =>
      (obj.metadata as O).name === "item-259" ? Promise.reject(new Error("lost response")) : apply(obj, create);
    const out = await kubeApply(applyInput(c, rendered, p));
    expect(out).toMatchObject({ ok: false, progress: { acknowledged: 260, unconfirmed: true } });
    expect(out.applied).toHaveLength(260);
  });

  it("leaves an already narrow namespace and administrator policies unchanged", async () => {
    const c = seeded();
    const rendered = render(TARGET);
    const p = await planned(c, rendered);
    expect((await kubeApply(applyInput(c, rendered, p))).ok).toBe(true);
    const narrow = await kubeApply(applyInput(c, rendered, p, "narrow"));
    expect(narrow).toMatchObject({ ok: true, progress: { acknowledged: 0 } });
    expect(narrow.applied).toHaveLength(0);
  });

  it("creates every object in plan order, gates each deferred dry run after the Namespace, and re-runs UNCHANGED", async () => {
    const rendered = render(TARGET);
    const c = seeded();
    const p = await planned(c, rendered);
    const deferred = p.plan.objects.filter((o) => o.dry_run_sha256 === null).map((o) => `${o.kind}//${o.name}`);
    expect(deferred.length).toBeGreaterThan(0);
    c.calls.length = 0;

    const r = await kubeApply(applyInput(c, rendered, p));
    expect(r.ok, JSON.stringify(r)).toBe(true);
    expect(r.applied.map((a) => `${a.kind}/${a.name}`)).toEqual(
      p.plan.objects.filter((o) => o.action !== "unchanged").map((o) => `${o.kind}/${o.name}`),
    );
    expect(r.applied.every((a) => (a.kind === "Namespace" ? a.action === "modify" : a.action === "create"))).toBe(true);
    expect(writes(c)[0]).toBe("APPLY Namespace//wardensec");
    // A deferred object is dry-run, after the Namespace was written, right before its own write.
    const cm = p.plan.objects.find((o) => o.dry_run_sha256 === null && o.kind === "Deployment");
    const id = `Deployment/wardensec/${cm?.name}`;
    const at = c.calls.lastIndexOf(`DRYRUN ${id}`);
    expect(at).toBeGreaterThan(c.calls.indexOf("APPLY Namespace//wardensec"));
    expect(c.calls[at + 1]).toBe(`APPLY ${id}`);

    const again = await planned(c, rendered);
    expect(again.plan.objects.filter((o) => o.action !== "unchanged")).toEqual([]);
    c.calls.length = 0;
    const re = await kubeApply(applyInput(c, rendered, again));
    expect(re).toMatchObject({ ok: true, applied: [] });
    expect(writes(c)).toEqual([]);
  });

  it("never touches an object that is NOT OURS", async () => {
    const rendered = render(TARGET);
    const c = seeded();
    await kubeApply(applyInput(c, rendered, await planned(c, rendered)));
    const other = { apiVersion: "v1", kind: "ConfigMap", metadata: { name: "someone-else", namespace: "wardensec" } };
    c.put(other);
    const p = await planned(c, rendered);
    expect(p.plan.not_ours).toEqual([{ kind: "ConfigMap", name: "someone-else" }]);
    c.calls.length = 0;
    expect((await kubeApply(applyInput(c, rendered, p))).ok).toBe(true);
    expect(c.calls.filter((x) => x.includes("someone-else"))).toEqual([]);
  });
});

describe("the plan the hands take", () => {
  it("refuses a hash that is not the plan's, a plan of other values, and a render that is not the one planned", async () => {
    const rendered = render(TARGET);
    const c = seeded();
    const p = await planned(c, rendered);
    const cases: KubeApplyInput[] = [
      applyInput(c, rendered, { plan: p.plan, kube_plan_sha256: H("f") }),
      { ...applyInput(c, rendered, p), values_sha256: H("e") },
      applyInput(
        c,
        rendered.map((o) =>
          o.kind === "Deployment" ? { ...o, metadata: { ...(o.metadata as O), labels: { x: "y" } } } : o,
        ),
        p,
      ),
      applyInput(
        c,
        rendered.filter((o) => o.kind !== "CronJob"),
        p,
      ),
    ];
    for (const input of cases) {
      const r = await kubeApply(input);
      expect(r.ok).toBe(false);
      expect(r.ok ? null : r.refusals[0]?.code).toBe("GATE_KUBE_PLAN_FOREIGN");
    }
    expect(writes(c)).toEqual([]);
  });

  it("refuses a plan the cluster no longer gives, before any write", async () => {
    const rendered = render(TARGET);
    const c = seeded();
    await kubeApply(applyInput(c, rendered, await planned(c, rendered)));
    const p = await planned(c, rendered);
    const deployment = rendered.find((o) => o.kind === "Deployment") as KubeObject;
    c.put(deployment, (o) => ((o.spec as O).replicas = 7), "999");
    c.calls.length = 0;
    const r = await kubeApply(applyInput(c, rendered, p));
    expect(r.ok ? null : r.refusals.map((x) => x.code)).toEqual(["GATE_KUBE_PLAN_FOREIGN"]);
    expect(writes(c)).toEqual([]);
  });

  it("stops at a deferred object a webhook mutates, before writing it", async () => {
    const rendered = render(TARGET);
    const c = seeded();
    const p = await planned(c, rendered);
    c.injections.push({
      manager: "mesh-injector",
      mutate: (body) => {
        if (body.kind !== "ServiceAccount") return null;
        body.automountServiceAccountToken = true;
        return { "f:automountServiceAccountToken": {} };
      },
    });
    const r = await kubeApply(applyInput(c, rendered, p));
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.refusals[0]?.code).toBe("GATE_KUBE_UNDECLARED");
    expect(r.refusals[0]?.detail).toContain("mesh-injector");
    expect(writes(c).some((w) => w.startsWith("APPLY ServiceAccount/"))).toBe(false);
    expect(r.applied).toEqual([]);
  });

  // The External Secrets Operator adds its cleanup finalizer to every ExternalSecret it reconciles.
  const ESO_FINALIZER = "externalsecrets.external-secrets.io/externalsecret-cleanup";
  const finalizerInjection = (manager: string, operation: "Apply" | "Update", spec = false) => ({
    manager,
    operation,
    mutate: (body: O) => {
      if (body.kind !== "ExternalSecret") return null;
      (body.metadata as O).finalizers = [ESO_FINALIZER];
      if (spec) (body.spec as O).x = 1;
      return {
        "f:metadata": { "f:finalizers": { ".": {}, [`v:${JSON.stringify(ESO_FINALIZER)}`]: {} } },
        ...(spec ? { "f:spec": { "f:x": {} } } : {}),
      };
    },
  });

  it("writes an ExternalSecret the operator has put its finalizer on: dry run and read-back both pass", async () => {
    const rendered = render(TARGET);
    expect(rendered.some((o) => o.kind === "ExternalSecret")).toBe(true);
    const c = seeded();
    const p = await planned(c, rendered);
    c.injections.push(finalizerInjection("external-secrets", "Update"));
    const r = await kubeApply(applyInput(c, rendered, p));
    expect(r.ok, JSON.stringify(r)).toBe(true);
    expect(r.applied.some((a) => a.kind === "ExternalSecret")).toBe(true);
    const es = rendered.find((o) => o.kind === "ExternalSecret") as KubeObject;
    const live = c.live.get(`ExternalSecret/wardensec/${(es.metadata as O).name}`);
    expect(((live as O).metadata as O).finalizers).toEqual([ESO_FINALIZER]);
  });

  it("stops at an ExternalSecret a stranger changed beyond its finalizer, naming every field and its holder", async () => {
    const rendered = render(TARGET);
    const c = seeded();
    const p = await planned(c, rendered);
    c.injections.push(finalizerInjection("some-operator", "Update", true));
    const r = await kubeApply(applyInput(c, rendered, p));
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.refusals[0]?.code).toBe("GATE_KUBE_UNDECLARED");
    expect(r.refusals[0]?.detail).toMatch(
      /^ExternalSecret wardensec\/wardensec-[a-z-]+ \(fingerprint [0-9a-f]{12}\): 2 field\(s\) NOT DECLARED: metadata\.finalizers held by some-operator \(Update\); spec\.x held by some-operator \(Update\)$/,
    );
    expect(writes(c).some((w) => w.startsWith("APPLY ExternalSecret/"))).toBe(false);
  });

  it("stops at an ExternalSecret whose finalizer a stranger applied: a second delivery, as before", async () => {
    const rendered = render(TARGET);
    const c = seeded();
    const p = await planned(c, rendered);
    c.injections.push(finalizerInjection("some-operator", "Apply"));
    const r = await kubeApply(applyInput(c, rendered, p));
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.refusals[0]?.code).toBe("GATE_KUBE_UNDECLARED");
    expect(r.refusals[0]?.detail).toContain("metadata.finalizers held by some-operator (Apply)");
    expect(writes(c)).toEqual([]);
  });

  it("stops at the first refused write and never retries it", async () => {
    const rendered = render(TARGET);
    const c = seeded();
    const p = await planned(c, rendered);
    const dep = rendered.find((o) => o.kind === "Deployment") as KubeObject;
    const id = `Deployment/wardensec/${(dep.metadata as O).name}`;
    c.applyRefusals.set(id, {
      ok: false,
      why: "conflict",
      status: 409,
      reason: "Conflict",
      fenced: 'conflict with "helm"',
    });
    const r = await kubeApply(applyInput(c, rendered, p));
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.refusals).toEqual([
      {
        code: "GATE_KUBE_REFUSED",
        detail: `the apply of ${ownershipObjectName(refOf(dep))}: a field manager conflict`,
      },
    ]);
    expect(r.fenced).toEqual([]);
    expect(JSON.stringify(r)).not.toContain('conflict with "helm"');
    expect(writes(c).filter((w) => w === `APPLY ${id}`)).toHaveLength(1);
    expect(writes(c).some((w) => w.startsWith("APPLY CronJob/"))).toBe(false);
  });
});

describe("an apply against a cluster without its prerequisites", () => {
  it("stops with the External Secrets Operator's fixed sentence, not GATE_KUBE_REFUSED, and writes nothing after", async () => {
    const rendered = render(TARGET);
    const c = seeded();
    const p = await planned(c, rendered);
    const es = rendered.find((o) => o.kind === "ExternalSecret") as KubeObject;
    const id = `ExternalSecret/wardensec/${(es.metadata as O).name}`;
    c.applyRefusals.set(id, { ok: false, why: "not_served", status: 404, reason: "NotFound", fenced: "x" });
    const r = await kubeApply(applyInput(c, rendered, p));
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.refusals).toEqual([
      {
        code: "GATE_KUBE_PREREQUISITE",
        detail: `${EXTERNAL_SECRETS.sentence} Object ${ownershipObjectName(refOf(es))}.`,
      },
    ]);
    expect(writes(c).filter((w) => w === `APPLY ${id}`)).toHaveLength(1);
    expect(writes(c).some((w) => w.startsWith("APPLY CronJob/"))).toBe(false);
  });
});

describe("an apply against a load balancer controller installed but not answering", () => {
  const failed = (webhook: string) =>
    ({
      ok: false,
      why: "webhook_unreachable",
      status: 500,
      reason: "InternalError",
      webhook,
      fenced: `Internal error occurred: failed calling webhook "${webhook}": failed to call webhook`,
    }) as const;
  const consoleService = (rendered: readonly KubeObject[]) =>
    rendered.find((o) => o.kind === "Service" && (o.metadata as O).name === "wardensec-console") as KubeObject;

  it("stops at the Service the controller's mutating webhook could not admit, naming it, and writes nothing after", async () => {
    const rendered = render(TARGET);
    const c = seeded();
    const p = await planned(c, rendered);
    const id = `Service/wardensec/${(consoleService(rendered).metadata as O).name}`;
    c.applyRefusals.set(id, failed("mservice.elbv2.k8s.aws"));
    const r = await kubeApply(applyInput(c, rendered, p));
    if (r.ok) throw new Error("applied");
    expect(r.refusals).toEqual([
      {
        code: "GATE_KUBE_LBC_WEBHOOK_UNREACHABLE",
        detail: `The admission request was refused (500 InternalError) because the AWS Load Balancer Controller did not answer. Object ${ownershipObjectName(refOf(consoleService(rendered)))}.`,
      },
    ]);
    expect(r.fenced).toEqual([]);
    expect(writes(c).some((w) => w.startsWith("APPLY Deployment/"))).toBe(false);
  });

  it("any other webhook stays GATE_KUBE_REFUSED at apply", async () => {
    const rendered = render(TARGET);
    const c = seeded();
    const p = await planned(c, rendered);
    const id = `Service/wardensec/${(consoleService(rendered).metadata as O).name}`;
    c.applyRefusals.set(id, failed("mservice.example.com"));
    const r = await kubeApply(applyInput(c, rendered, p));
    if (r.ok) throw new Error("applied");
    expect(r.refusals.map((x) => x.code)).toEqual(["GATE_KUBE_REFUSED"]);
    expect(r.refusals[0]?.detail).toBe(
      `the apply of ${ownershipObjectName(refOf(consoleService(rendered)))}: refused (500 InternalError)`,
    );
  });
});

describe("the images policy: union, then narrow", () => {
  async function installed(): Promise<FakeCluster> {
    const old = render(RUNNING);
    const c = seeded(RUNNING);
    const r = await kubeApply(applyInput(c, old, await planned(c, old)));
    expect(r.ok).toBe(true);
    const prior = { sha256: generation(RUNNING), image: RUNNING };
    seedAccess(c, render(TARGET), prior);
    predecessors.set(c, prior);
    return c;
  }

  it("applies the running and the target reference together, then only the target", async () => {
    const c = await installed();
    const rendered = render(TARGET);
    const p = await planned(c, rendered);
    const u = await kubeApply({ ...applyInput(c, rendered, p), predecessorRef: RUNNING });
    expect(u.ok, JSON.stringify(u)).toBe(true);
    expect(imagesOf(c)).toEqual({
      wardensec: [TARGET],
      "wardensec-console": [TARGET, RUNNING],
      "wardensec-egress": [TARGET, RUNNING],
    });
    c.calls.length = 0;
    const n = await kubeApply({ ...applyInput(c, rendered, p, "narrow"), predecessorRef: RUNNING });
    expect(n).toMatchObject({
      ok: true,
      phase: "narrow",
      applied: [{ kind: "Namespace", name: "wardensec", action: "modify" }],
    });
    expect(writes(c)).toEqual(["APPLY Namespace//wardensec"]);
    expect(imagesOf(c)).toEqual({
      wardensec: [TARGET],
      "wardensec-console": [TARGET],
      "wardensec-egress": [TARGET],
    });
    // A re-plan after the narrow finds nothing to do.
    const again = await planned(c, rendered);
    expect(again.plan.objects.filter((o) => o.action !== "unchanged")).toEqual([]);
  });

  // The API server's own Status for the namespace policy's generation denial: the policy and binding are named in the
  // details' cause, the step that recognises it.
  const denial = (policy: string, cause: boolean) => {
    const message = "Select only the administrator-approved generations and console target.";
    const named = `ValidatingAdmissionPolicy '${policy}' with binding '${policy}' denied request: ${message}`;
    return {
      ok: false,
      why: "refused",
      status: 403,
      reason: "Forbidden",
      fenced: `namespaces "wardensec" is forbidden: ${named}`,
      ...(cause ? { admission: { policy, binding: policy, message } } : {}),
    } as const;
  };
  const transitions = [
    {
      name: "admission observes the approved generations after fifteen seconds",
      policy: "wardensec-namespace",
      cause: true,
      denials: 15,
    },
    {
      name: "admission never observes them within the bound",
      policy: "wardensec-namespace",
      cause: true,
      denials: Infinity,
    },
    { name: "another policy denies the selection", policy: "wardensec-guard", cause: true, denials: Infinity },
    { name: "only the server's text names the policy", policy: "wardensec-namespace", cause: false, denials: Infinity },
  ];
  it.each(transitions)("waits on a Namespace transition only for its own policy's denial: $name", async (row) => {
    const c = await installed();
    const rendered = render(TARGET);
    const review = await planned(c, rendered);
    const dryRun = c.dryRunApply.bind(c);
    const pauses: number[] = [];
    const previews: unknown[] = [];
    let now = 0;
    c.calls.length = 0;
    c.dryRunApply = (object, operation) => {
      const metadata = object.metadata as { annotations?: Record<string, string>; resourceVersion?: string };
      if (
        object.kind !== "Namespace" ||
        metadata.annotations?.["wardensec.ai/scanner-generation"] !== "closed" ||
        previews.length >= row.denials
      )
        return dryRun(object, operation);
      previews.push(metadata);
      return Promise.resolve(denial(row.policy, row.cause));
    };
    const result = await kubeApply({
      ...applyInput(c, rendered, review),
      now: () => now,
      sleep: (ms) => {
        pauses.push(ms);
        now += ms;
        return Promise.resolve();
      },
    });
    const policy = await c.get({
      apiVersion: "admissionregistration.k8s.io/v1",
      kind: "ValidatingAdmissionPolicy",
      namespace: null,
      name: "wardensec-namespace",
    });
    const observed = row.policy === "wardensec-namespace" && row.cause;
    if (row.denials === 15) {
      expect(result, JSON.stringify(result)).toMatchObject({ ok: true });
      expect(pauses.filter((ms) => ms === 1000).length).toBeGreaterThanOrEqual(15);
      expect(previews).toHaveLength(15);
      expect(writes(c)).toContain("APPLY Namespace//wardensec");
      return;
    }
    expect(result).toMatchObject({
      ok: false,
      applied: [],
      refusals: observed
        ? [
            {
              code: "GATE_KUBE_ROLLOUT_PENDING",
              detail: `Namespace admission has not observed ValidatingAdmissionPolicy wardensec-namespace generation ${String(((policy as KubeObject).metadata as O).generation)} with binding wardensec-namespace within 60 seconds: it still refuses release generation ${"2".repeat(16)} and ${"1".repeat(16)}, and the policy reports observed generation 1. Nothing was written. Run warden setup go again.`,
            },
          ]
        : [{ code: "GATE_KUBE_REFUSED", detail: "the dry run of Namespace wardensec: refused (403 Forbidden)" }],
    });
    // One bound for the invocation, polled once a second; no other denial waits at all.
    expect(pauses).toEqual(observed ? Array.from({ length: 60 }, () => 1000) : []);
    expect(previews).toHaveLength(observed ? 61 : 1);
    expect(new Set(previews.map((row) => JSON.stringify(row))).size).toBe(1);
    expect(writes(c)).toEqual([]);
  });

  it.each([
    { name: "observes it after twenty seconds", denials: 20 },
    { name: "never observes it", denials: Infinity },
  ])("plans an upgrade only once namespace admission observes the approved generations: $name", async ({ denials }) => {
    const c = await installed();
    const rendered = render(TARGET);
    const dryRun = c.dryRunApply.bind(c);
    let asked = 0;
    c.dryRunApply = (object, operation) =>
      object.kind === "Namespace" && asked++ < denials
        ? Promise.resolve(denial("wardensec-namespace", true))
        : dryRun(object, operation);
    let now = 0;
    const clock = {
      now: () => now,
      sleep: (ms: number) => {
        now += ms;
        return Promise.resolve();
      },
    };
    c.calls.length = 0;
    const r = await kubeDryRun({ ...dryInput(c, rendered), admission: { clock, deadline: 60_000 } });
    expect(writes(c)).toEqual([]);
    if (denials === 20) {
      expect(r.ok, JSON.stringify(r)).toBe(true);
      expect(asked).toBe(21);
      expect(now).toBe(20_000);
      return;
    }
    expect(r.ok).toBe(false);
    expect(r.ok ? [] : r.refusals).toContainEqual({
      code: "GATE_KUBE_REFUSED",
      detail: expect.stringMatching(
        /^Namespace admission has not observed ValidatingAdmissionPolicy wardensec-namespace generation \d+ with binding wardensec-namespace within 60 seconds: it still refuses release generation 2{16}, and the policy reports observed generation 1\. Nothing was written\./,
      ),
    });
    expect(asked).toBe(61);
  });

  // The live images policy refuses a workload of the target release until the union widens it (a real API server's
  // answer, the envtest steps). So an upgrade's plan defers the workloads' dry run to the apply, after the union policy is
  // written, where they pass the same NOT DECLARED gate before they are written.
  it("defers the workloads' dry run of an upgrade until the union policy is written, and still writes them", async () => {
    const c = await installed();
    const rendered = render(TARGET);
    const workloads = rendered.filter((o) => o.kind === "Deployment" || o.kind === "CronJob");
    const deny = {
      ok: false,
      why: "refused",
      status: 403,
      reason: "Forbidden",
      fenced: "ValidatingAdmissionPolicy 'wardensec-images' denied request",
    } as const;
    const ids = workloads.map((o) => `${String(o.kind)}/wardensec/${String((o.metadata as O).name)}`);
    for (const id of ids) c.refusals.set(id, deny);
    c.calls.length = 0;
    const p = await planned(c, rendered);
    expect(c.calls.filter((x) => ids.some((id) => x === `DRYRUN ${id}`))).toEqual([]);
    for (const o of p.plan.objects.filter((x) => x.kind === "Deployment" || x.kind === "CronJob")) {
      expect(o, o.name).toMatchObject({ action: "modify", dry_run_sha256: null, undeclared: [] });
    }
    // The union writes the widened policy first; from then the target's workloads are admitted.
    const policy = "Namespace//wardensec";
    const before = c.calls.length;
    const unionApply = c.apply.bind(c);
    c.apply = async (o, create) => {
      const out = await unionApply(o, create);
      if (o.kind === "Namespace") {
        for (const id of ids) c.refusals.delete(id);
      }
      return out;
    };
    const u = await kubeApply({ ...applyInput(c, rendered, p), predecessorRef: RUNNING });
    expect(u.ok, JSON.stringify(u)).toBe(true);
    const after = c.calls.slice(before);
    const at = (x: string) => after.indexOf(x);
    for (const id of ids) {
      expect(at(`DRYRUN ${id}`), id).toBeGreaterThan(at(`APPLY ${policy}`));
      expect(at(`APPLY ${id}`), id).toBeGreaterThan(at(`DRYRUN ${id}`));
    }
    // Once the target is the only release admitted, a re-plan dry-runs the workloads again and finds nothing to do.
    const n = await kubeApply({ ...applyInput(c, rendered, p, "narrow"), predecessorRef: RUNNING });
    expect(n.ok).toBe(true);
    const again = await planned(c, rendered);
    expect(again.plan.objects.filter((o) => o.action !== "unchanged")).toEqual([]);
    expect(again.plan.objects.every((o) => o.dry_run_sha256 !== null)).toBe(true);
  });

  // The API server enforces the written policy a moment later: a deferred workload refused meanwhile is dry-run again,
  // a bounded number of times, and only after the union wrote the policy over a live one.
  it("dry-runs a deferred workload again while the written policy takes effect, and gives up after its tries", async () => {
    const deny = {
      ok: false,
      why: "refused",
      status: 403,
      reason: "Forbidden",
      fenced: "ValidatingAdmissionPolicy 'wardensec-images' with binding 'wardensec-images' denied request",
    } as const;
    const run = async (refusedFor: number) => {
      const c = await installed();
      const rendered = render(TARGET);
      const dep = rendered.find((o) => o.kind === "Deployment") as KubeObject;
      const id = `Deployment/wardensec/${String((dep.metadata as O).name)}`;
      const p = await planned(c, rendered);
      // Only the union's own calls: the install wrote every object of the running release before it.
      c.calls.length = 0;
      const dryRun = c.dryRunApply.bind(c);
      let refused = 0;
      c.dryRunApply = (o, operation) => {
        if (o === dep || (o.kind === "Deployment" && (o.metadata as O).name === (dep.metadata as O).name)) {
          if (refused < refusedFor) {
            refused++;
            return Promise.resolve(deny);
          }
        }
        return dryRun(o, operation);
      };
      const slept: number[] = [];
      const r = await kubeApply({
        ...{ ...applyInput(c, rendered, p), predecessorRef: RUNNING },
        sleep: async (ms) => {
          await Promise.resolve();
          slept.push(ms);
        },
      });
      return { r, slept, refused, writes: writes(c), id, name: String((dep.metadata as O).name) };
    };
    const policy = "APPLY Namespace//wardensec";
    const soon = await run(3);
    expect(soon.r.ok, JSON.stringify(soon.r)).toBe(true);
    expect(soon.slept).toEqual([1000, 1000, 1000]);
    expect(soon.refused).toBe(3);
    expect(soon.writes).toContain(`APPLY ${soon.id}`);
    expect(soon.writes.indexOf(`APPLY ${soon.id}`)).toBeGreaterThan(soon.writes.indexOf(policy));
    const never = await run(1000);
    expect(never.r).toMatchObject({
      ok: false,
      refusals: [
        {
          code: "GATE_KUBE_REFUSED",
          detail: `the dry run of Deployment ${never.name}: Warden's images policy refused the workload (403 Forbidden)`,
        },
      ],
    });
    expect(never.slept).toHaveLength(10);
    // The first dry run and one per try: the last answer is a refusal, so the workload is never written.
    expect(never.refused).toBe(11);
    expect(never.writes).toContain(policy);
    expect(never.writes).not.toContain(`APPLY ${never.id}`);
    expect(never.r.applied.map((a) => `${a.kind}/${a.name}`)).not.toContain(`Deployment/${never.name}`);
  });

  it("narrow never admits a reference no union admitted (a plan for a target that was never unioned)", async () => {
    const c = await installed();
    const rendered = render(TARGET);
    const p = await planned(c, rendered);
    c.calls.length = 0;
    const r = await kubeApply({ ...applyInput(c, rendered, p, "narrow"), predecessorRef: RUNNING });
    expect(r.ok ? null : r.refusals[0]?.code).toBe("GATE_KUBE_PLAN_FOREIGN");
    expect(writes(c)).toEqual([]);
    expect(imagesOf(c)).toEqual({
      wardensec: [RUNNING],
      "wardensec-console": [RUNNING],
      "wardensec-egress": [RUNNING],
    });
  });

  // An older completed plan's narrow, replayed while a newer union's rollout stands, would narrow the images policy
  // back to the old release and refuse the new pods. The live list must be the one this plan's union writes.
  it("refuses an older plan's narrow while a newer union stands, and writes nothing", async () => {
    const old = render(RUNNING);
    const c = seeded(RUNNING);
    const first = await planned(c, old);
    expect((await kubeApply(applyInput(c, old, first))).ok).toBe(true);
    const prior = { sha256: generation(RUNNING), image: RUNNING };
    seedAccess(c, render(TARGET), prior);
    predecessors.set(c, prior);
    const rendered = render(TARGET);
    const p = await planned(c, rendered);
    expect((await kubeApply({ ...applyInput(c, rendered, p), predecessorRef: RUNNING })).ok).toBe(true);
    c.calls.length = 0;
    const stale = applyInput(c, old, first, "narrow");
    delete (stale as { previousRelease?: string }).previousRelease;
    delete (stale as { predecessorRef?: string }).predecessorRef;
    const r = await kubeApply(stale);
    expect(r.ok ? null : r.refusals[0]?.code).toBe("GATE_KUBE_PLAN_FOREIGN");
    expect(writes(c)).toEqual([]);
    expect(imagesOf(c)).toEqual({
      wardensec: [TARGET],
      "wardensec-console": [TARGET, RUNNING],
      "wardensec-egress": [TARGET, RUNNING],
    });
    // The newer plan's own narrow still goes.
    expect((await kubeApply(applyInput(c, rendered, p, "narrow"))).ok).toBe(true);
  });

  it("narrow binds the render's images policy to the plan", async () => {
    const c = await installed();
    const rendered = render(TARGET);
    const p = await planned(c, rendered);
    const r = await kubeApply(applyInput(c, render(RUNNING), p, "narrow"));
    expect(r.ok ? null : r.refusals[0]?.code).toBe("GATE_KUBE_PLAN_FOREIGN");
    expect(writes(c).filter((w) => w.includes(`ValidatingAdmissionPolicy//${IMAGES_POLICY}`))).toHaveLength(0); // administrator-owned throughout
  });

  it("is the render's own object when nothing widens, and carries no foreign or third reference", () => {
    const target = render(TARGET).find(
      (o) => o.kind === "ValidatingAdmissionPolicy" && (o.metadata as O).name === IMAGES_POLICY,
    ) as KubeObject;
    expect(listOutgoingGeneration(target)).toBe(target);
    const both = listOutgoingGeneration(target, { sha256: generation(RUNNING), image: RUNNING });
    for (const sa of admissionAccounts) expect(declaredImages(both.spec)?.[sa]).toEqual([TARGET, RUNNING].sort());
    expect(() => listOutgoingGeneration(both, { sha256: "3".repeat(64), image: TARGET })).toThrow();
    for (const invalid of [
      { stranger: [RUNNING] },
      { wardensec: [RUNNING, TARGET] },
      { wardensec: [REPO + ":latest"] },
    ]) {
      const drift = structuredClone(target);
      setGenerationLiteral(drift.spec, { [generation(TARGET)]: invalid });
      expect(declaredImages(drift.spec)).toBeNull();
    }
  });

  it("refuses a same-repository digest introduced after approval without repairing the administrator's policy", async () => {
    const rendered = render(TARGET),
      c = seeded();
    const p = await planned(c, rendered);
    const policy = c.live.get("ValidatingAdmissionPolicy//wardensec-images") as KubeObject;
    setGenerationLiteral(policy.spec, { [generation(TARGET)]: { wardensec: [RUNNING] } });
    const out = await kubeApply(applyInput(c, rendered, p));
    expect(out.ok).toBe(false);
    expect(writes(c)).toEqual([]);
  });

  it.each([
    [false, IMAGES_POLICY],
    [true, IMAGES_POLICY],
    [true, "wardensec-guard"],
  ] as const)("rechecks an unchanged policy before skipping it (writer %s, policy %s)", async (writer, name) => {
    const rendered = render(TARGET, writer);
    const c = seeded(TARGET, writer);
    expect((await kubeApply(applyInput(c, rendered, await planned(c, rendered)))).ok).toBe(true);
    const plan = await planned(c, rendered);
    const get = c.get.bind(c);
    let reads = 0;
    c.get = async (ref) => {
      const live = await get(ref);
      if (ref.kind === "ValidatingAdmissionPolicy" && ref.name === name && ++reads === 2 && live) {
        const lists = declaredImages(live.spec);
        if (!lists?.["wardensec-console"]) throw new Error("missing console pins");
        lists["wardensec-console"].push(RUNNING);
        setGenerationLiteral(live.spec, { [generation(TARGET)]: lists });
      }
      return live;
    };
    c.calls.length = 0;
    expect(await kubeApply(applyInput(c, rendered, plan))).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_KUBE_PLAN_FOREIGN" }],
    });
    expect(writes(c)).toEqual([]);
  });

  it("closes then reopens by version-checked Namespace writes and never copies fields from live policies", async () => {
    const c = await installed(),
      rendered = render(TARGET);
    const p = await planned(c, rendered);
    const apply = c.apply.bind(c),
      bodies: KubeObject[] = [];
    c.apply = (obj, create) => {
      if (obj.kind === "Namespace") {
        const live = c.live.get("Namespace//wardensec");
        if (!live) throw new Error("missing namespace");
        const v = (live.metadata as O).resourceVersion;
        expect((obj.metadata as O).resourceVersion).toBe(v);
        bodies.push(structuredClone(obj));
      }
      expect(obj.kind).not.toMatch(/^ValidatingAdmissionPolicy/);
      return apply(obj, create);
    };
    const result = await kubeApply(applyInput(c, rendered, p));
    expect(result.ok, JSON.stringify(result)).toBe(true);
    expect(bodies.map((o) => ((o.metadata as O).annotations as O)["wardensec.ai/scanner-generation"])).toEqual([
      "closed",
      generation(TARGET),
    ]);
    expect(result.progress.acknowledged).toBe(result.applied.length);
    const poisoned = c.live.get("ValidatingAdmissionPolicy//wardensec-images") as KubeObject;
    (poisoned.spec as O).validations = [{ expression: "true" }];
    (poisoned.metadata as O).annotations = { "fixture.invalid/copied": "unexpected" };
    c.calls.length = 0;
    expect((await kubeApply(applyInput(c, rendered, p, "narrow"))).ok).toBe(false);
    expect(writes(c)).toEqual([]);
  });

  it("stops the union on a live policy someone else widened, before writing it", async () => {
    const c = await installed();
    const rendered = render(TARGET);
    const p = await planned(c, rendered);
    const live = c.live.get(`ValidatingAdmissionPolicy//${IMAGES_POLICY}`) as O;
    setGenerationLiteral(live.spec, {
      [generation(TARGET)]: { wardensec: [`evil.invalid/x@sha256:${"9".repeat(64)}`] },
    });

    c.calls.length = 0;
    const r = await kubeApply({ ...applyInput(c, rendered, p), predecessorRef: RUNNING });
    expect(r.ok ? null : r.refusals[0]?.code).toBe("GATE_KUBE_REFUSED");
    expect(writes(c).filter((w) => w.includes(`ValidatingAdmissionPolicy//${IMAGES_POLICY}`))).toEqual([]);
  });
});

describe("the head-to-hands invoke", () => {
  const ok = {
    ok: true,
    phase: "union",
    kube_plan_sha256: H("a"),
    progress: { acknowledged: 1 },
    applied: [{ kind: "Namespace", name: "wardensec", action: "create" }],
  };
  const replanTo = (sha: string) => async () => ({ ok: true as const, plan: {} as never, kube_plan_sha256: sha });
  const memUnions = (done: string[] = []) => {
    const set = new Set(done);
    return {
      set,
      record: async (sha: string) => {
        await Promise.resolve();
        set.add(sha);
      },
      completed: async (sha: string) => {
        await Promise.resolve();
        return set.has(sha);
      },
    };
  };

  it("re-plans before a union and refuses a stale plan without invoking the hands", async () => {
    const sent: string[] = [];
    const r = await headKubeApply(
      {
        replan: replanTo(H("b")),
        unions: memUnions(),
        invoke: async (p) => {
          await Promise.resolve();
          sent.push(p);
          return JSON.stringify(ok);
        },
      },
      { plan_sha256: H("a"), phase: "union" },
    );
    expect(r).toMatchObject({ ok: false, refusals: [{ code: "GATE_PLAN_STALE" }] });
    expect(sent).toEqual([]);
  });

  it.each(["transport", "window"] as const)(
    "records POST evidence, logs one handoff refusal (%s), and resumes only from that receipt",
    async (failure) => {
      const plan_sha256 = H("a");
      const rows = new Map<string, Uint8Array>();
      const unions = bucketUnionRecords({
        get: (key) => Promise.resolve(rows.get(key) ?? null),
        putIfAbsent(key, bytes) {
          if (rows.has(key)) return Promise.resolve("exists");
          rows.set(key, bytes);
          return Promise.resolve("put");
        },
      });
      const request = { plan_sha256, phase: "union" as const };
      const sent: string[] = [];
      const replan = replanTo(plan_sha256);
      let interrupted = true;
      let invocations = 0;
      const deps = {
        replan,
        unions,
        beforeInvoke: () =>
          Promise.resolve(
            interrupted && failure === "window" && ++invocations === 2
              ? { code: "GATE_KUBE_REFUSED" as const, detail: "The setup window closed before handoff." }
              : null,
          ),
        async invoke(payload: string) {
          const r = JSON.parse(payload) as { op: string };
          sent.push(r.op);
          if (r.op === "apply")
            return JSON.stringify({
              ...ok,
              applied: [{ kind: "ConfigMap", name: "born", action: "create" }],
              progress: { acknowledged: 1 },
              births: [
                {
                  kind: "ConfigMap",
                  namespace: "wardensec",
                  name: "born",
                  uid: "22222222-2222-4222-8222-222222222222",
                  version: "257",
                  fields: {
                    declared: { "f:data": {} },
                    post: { "f:data": {} },
                    post_values_sha256: [H("b")],
                    post_sha256: createHash("sha256")
                      .update(JSON.stringify([JSON.stringify(["f:data"])]))
                      .digest("hex"),
                  },
                },
              ],
            });
          if (r.op === "ownership") {
            expect((await unions.readBirths?.(plan_sha256))?.births).toHaveLength(1);
            if (interrupted) throw new Error("interrupted");
            return JSON.stringify({ ok: true, op: "ownership", kube_plan_sha256: plan_sha256 });
          }
          return "{}";
        },
      };
      expect(await headKubeApply(deps, { ...request, resume_only: true })).toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_PLAN_STALE" }],
      });
      expect(sent).toEqual([]);
      const output: string[] = [];
      const original = lineStdout.write;
      lineStdout.write = (line) => output.push(line);
      const identity = { kind: "ConfigMap", namespace: "wardensec", name: "born" };
      try {
        const refused = await headKubeApply(deps, request);
        expect(refused).toMatchObject({ ok: false, progress: { acknowledged: 1 } });
        if (refused.ok) throw new Error("handoff should stop");
        expect(refused.refusals[0]?.detail).toContain(ownershipObjectName(identity));
        expect(output.map((line) => JSON.parse(line) as unknown)).toMatchObject([
          {
            msg: "install_gate.kube_ownership",
            object: ownershipFingerprint(identity),
            attempt: 0,
            outcome: failure === "window" ? "handoff_dispatch_blocked" : "handoff_dispatch_unconfirmed",
          },
        ]);
        expect(output.join("")).not.toContain("born");
      } finally {
        lineStdout.write = original;
      }
      expect(sent).toEqual(failure === "window" ? ["apply"] : ["apply", "ownership"]);
      const resumeLog: string[] = [];
      lineStdout.write = (line) => resumeLog.push(line);
      try {
        const held = await headKubeApply(
          {
            ...deps,
            beforeInvoke: () =>
              Promise.resolve({ code: "GATE_KUBE_REFUSED", detail: "The setup window closed before resume." }),
          },
          { ...request, resume_only: true },
        );
        expect(held).toMatchObject({
          ok: false,
          refusals: [{ detail: `${ownershipObjectName(identity)} The setup window closed before resume.` }],
        });
        expect(resumeLog.map((line) => JSON.parse(line) as unknown)).toMatchObject([
          {
            msg: "install_gate.kube_ownership",
            object: ownershipFingerprint(identity),
            attempt: 0,
            outcome: "handoff_dispatch_blocked",
          },
        ]);
      } finally {
        lineStdout.write = original;
      }
      expect(sent).toEqual(failure === "window" ? ["apply"] : ["apply", "ownership"]);
      interrupted = false;
      expect(
        await headKubeApply(
          {
            ...deps,
            replan: () => {
              throw new Error("the original approval has a receipt");
            },
          },
          { ...request, resume_only: true },
        ),
      ).toMatchObject({ ok: true, progress: { acknowledged: 1 } });
      expect(sent).toEqual(
        failure === "window" ? ["apply", "ownership", "settle"] : ["apply", "ownership", "ownership", "settle"],
      );
    },
  );

  it("sends the hands the hash and the phase only, and takes their answer strictly", async () => {
    const sent: string[] = [];
    const head = (answer: unknown, phase: "union" | "narrow" = "union") =>
      headKubeApply(
        {
          replan: replanTo(H("a")),
          unions: memUnions([H("a")]),
          invoke: async (p) => {
            await Promise.resolve();
            sent.push(p);
            return typeof answer === "string" ? answer : JSON.stringify(answer);
          },
        },
        { plan_sha256: H("a"), phase },
      );
    // The hands here answer every invoke with the apply's answer, so the settle that follows a union reads nothing.
    expect(await head(ok)).toEqual({ ...ok, controllers: "unread" });
    expect(JSON.parse(sent[0] as string)).toEqual({ op: "apply", kube_plan_sha256: H("a"), phase: "union" });
    expect(JSON.parse(sent[1] as string)).toEqual({ op: "settle", kube_plan_sha256: H("a") });
    expect(
      HandsApplyRequest.safeParse({ op: "apply", kube_plan_sha256: H("a"), phase: "union", objects: [] }).success,
    ).toBe(false);
    for (const bad of [
      "not json",
      { ...ok, progress: undefined },
      { ...ok, extra: 1 },
      { ...ok, kube_plan_sha256: H("c") },
      { ...ok, phase: "narrow" },
      { ...ok, applied: [{ kind: "Namespace", name: "Fire\nkeeper", action: "create" }] },
      {
        ok: false,
        phase: "union",
        kube_plan_sha256: H("a"),
        progress: { acknowledged: 0 },
        applied: [],
        refusals: [{ code: "GATE_NOPE", detail: "x" }],
        fenced: [],
      },
    ]) {
      expect(await head(bad), JSON.stringify(bad)).toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_KUBE_REFUSED" }],
      });
    }
    const refusal = {
      ok: false,
      phase: "union",
      kube_plan_sha256: H("a"),
      progress: { acknowledged: 0 },
      applied: [],
      refusals: [{ code: "GATE_KUBE_DRIFT", detail: "d" }],
      fenced: ["CustomerPrivate-Value-9922-DoNotReturn"],
    };
    expect(await head(refusal)).toEqual({
      ok: false,
      phase: "union",
      progress: { acknowledged: 0 },
      applied: [],
      refusals: [{ code: "GATE_KUBE_DRIFT", detail: "d" }],
      fenced: [],
    });
    // A narrow needs no re-plan: the cluster has moved on since the plan, by design.
    let replans = 0;
    await headKubeApply(
      {
        replan: async () => {
          await Promise.resolve();
          replans++;
          return { ok: true as const, plan: {} as never, kube_plan_sha256: H("z") };
        },
        unions: memUnions([H("a")]),
        invoke: async () => JSON.stringify({ ...ok, phase: "narrow" }),
      },
      { plan_sha256: H("a"), phase: "narrow" },
    );
    expect(replans).toBe(0);
  });

  it("sends a narrow only for a plan whose union completed, and records the unions the hands answered ok", async () => {
    const sent: string[] = [];
    const unions = memUnions();
    const invoke = async (p: string) => {
      await Promise.resolve();
      sent.push(p);
      const { phase } = JSON.parse(p) as { phase: string };
      return JSON.stringify({ ...ok, phase });
    };
    // A plan for a target consent would hold back, never unioned: the narrow is refused before the hands are asked.
    const early = await headKubeApply(
      { replan: replanTo(H("a")), unions, invoke },
      { plan_sha256: H("a"), phase: "narrow" },
    );
    expect(early).toMatchObject({ ok: false, refusals: [{ code: "GATE_KUBE_PLAN_FOREIGN" }] });
    expect(sent).toEqual([]);
    expect(
      await headKubeApply({ replan: replanTo(H("a")), unions, invoke }, { plan_sha256: H("a"), phase: "union" }),
    ).toMatchObject({ ok: true });
    expect(unions.set.has(H("a"))).toBe(true);
    expect(
      await headKubeApply({ replan: replanTo(H("a")), unions, invoke }, { plan_sha256: H("a"), phase: "narrow" }),
    ).toMatchObject({ ok: true });
    // A refused union records nothing.
    const none = memUnions();
    const refused = async () =>
      JSON.stringify({
        ok: false,
        phase: "union",
        kube_plan_sha256: H("a"),
        progress: { acknowledged: 0 },
        applied: [],
        refusals: [{ code: "GATE_KUBE_DRIFT", detail: "d" }],
        fenced: [],
      });
    await headKubeApply(
      { replan: replanTo(H("a")), unions: none, invoke: refused },
      { plan_sha256: H("a"), phase: "union" },
    );
    expect(none.set.size).toBe(0);
  });

  // After a union the hands read the controllers' answer; the head keeps it, and a controller that did not act refuses
  // the union with its own code, so no union is recorded and no narrow can follow.
  it("asks the hands to settle after a union, keeps what they measured, and refuses when a controller did not act", async () => {
    const reading = (state: string, object: string | null = null, reason: string | null = null) => ({
      state,
      object,
      reason,
    });
    const run = async (controllers: unknown, phase: "union" | "narrow" = "union") => {
      const sent: O[] = [];
      const kept: unknown[] = [];
      const unions = memUnions(phase === "narrow" ? [H("a")] : []);
      const r = await headKubeApply(
        {
          replan: replanTo(H("a")),
          unions,
          invoke: async (p) => {
            await Promise.resolve();
            const req = JSON.parse(p) as O;
            sent.push(req);
            return JSON.stringify(
              req.op === "settle"
                ? { ok: true, op: "settle", kube_plan_sha256: H("a"), controllers }
                : { ...ok, phase: req.phase },
            );
          },
          controllers: async (sha, m) => {
            await Promise.resolve();
            kept.push([sha, m]);
          },
        },
        { plan_sha256: H("a"), phase },
      );
      return { r, sent, kept, recorded: unions.set.has(H("a")) };
    };
    const settled = { waited_s: 3, eso: reading("settled"), lbc: reading("settled") };
    const good = await run(settled);
    expect(good.r).toEqual({ ...ok, controllers: "settled" });
    expect(good.kept).toEqual([[H("a"), settled]]);
    expect(good.recorded).toBe(true);

    const idle = {
      waited_s: 60,
      eso: reading("not_reconciling", "SecretStore wardensec-sm"),
      lbc: reading("not_reconciling", "TargetGroupBinding wardensec-console"),
    };
    const none = await run(idle);
    expect(none.r).toMatchObject({ ok: false, applied: ok.applied, fenced: [] });
    if (none.r.ok) return;
    expect(none.r.refusals).toEqual([
      { code: "GATE_KUBE_ESO_NOT_RECONCILING", detail: esoNotReconcilingSentence("SecretStore wardensec-sm", 60) },
      {
        code: "GATE_KUBE_LBC_NOT_RECONCILING",
        detail: lbcNotReconcilingSentence("TargetGroupBinding wardensec-console", 60),
      },
    ]);
    expect(none.kept).toEqual([[H("a"), idle]]);
    expect(none.recorded).toBe(false);

    const refused = await run({
      waited_s: 4,
      eso: reading("not_ready", "ExternalSecret wardensec-slack", "SecretSyncedError"),
      lbc: reading("settled"),
    });
    expect(refused.r).toMatchObject({ ok: false, refusals: [{ code: "GATE_KUBE_ESO_NOT_READY" }] });

    // A read the hands could not make, or an answer outside the shape, is unread: kept, never a refusal.
    for (const answer of [{ waited_s: 0, eso: reading("unread"), lbc: reading("settled") }, { waited_s: "x" }]) {
      const u = await run(answer);
      expect(u.r).toEqual({ ...ok, controllers: "unread" });
      expect(u.recorded).toBe(true);
      expect((u.kept[0] as [string, { eso: { state: string } }])[1].eso.state).toBe("unread");
    }

    const narrow = await run(idle, "narrow");
    expect(narrow.r).toEqual({ ...ok, phase: "narrow", controllers: null });
    expect(narrow.sent.map((x) => x.op)).toEqual(["apply"]);
    expect(narrow.kept).toEqual([]);
  });

  it("keeps union records write-once under gate/applied/, and never takes bytes it did not write", async () => {
    const objects = new Map<string, Uint8Array>();
    const store = {
      get: async (k: string) => {
        await Promise.resolve();
        return objects.get(k) ?? null;
      },
      putIfAbsent: async (k: string, b: Uint8Array) => {
        await Promise.resolve();
        if (objects.has(k)) return "exists" as const;
        objects.set(k, b);
        return "put" as const;
      },
    };
    const u = bucketUnionRecords(store);
    expect(appliedKey(H("a"))).toBe(`gate/applied/${H("a")}.json`);
    expect(await u.completed(H("a"))).toBe(false);
    await u.record(H("a"));
    await u.record(H("a"));
    expect(await u.completed(H("a"))).toBe(true);
    objects.set(appliedKey(H("b")), new TextEncoder().encode("{}"));
    expect(await u.completed(H("b"))).toBe(false);
    await expect(u.record(H("b"))).rejects.toThrow();
  });
});
