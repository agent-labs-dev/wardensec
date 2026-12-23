import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../../chart/render.js";
import { type DryRunOutcome, FIELD_MANAGER, type KubeObject, refOf } from "../../install/kube/client.js";
import { FakeCluster } from "./__fixtures__/apiserver-defaults.js";
import { KUBE_CONTROLLER_WRITES, type KubeDryRunInput, type KubePlan, kubeDryRun } from "./plan.js";

// On the sandbox install, `setup show --step A11` and `setup do --step A11` planned the same render against the
// same desired state seconds apart and got two plan hashes, because the plan carried what the cluster's controllers
// had just written: each object's resourceVersion, and a dry-run hash taken over the live-merged answer (its
// resourceVersion, generation, status, managedFields and the controllers' own annotations and finalizers). The hash
// must cover what the approver read: the rendered objects, each object's classification and the declared diff.

type O = Record<string, unknown>;
const CHART = join(fileURLToPath(new URL(".", import.meta.url)), "../../../charts/wardensec");
const chart = readChart(CHART);
const RENDERED = (() => {
  const v = structuredClone(chartValues(chart)) as O;
  const lb = (v.console as O).loadBalancer as O;
  lb.targetGroupBinding = true;
  lb.targetGroupArn = "arn:aws:elasticloadbalancing:eu-west-1:111122223333:targetgroup/wd-console/0123456789abcdef";
  return renderChart(chart, v).objects as KubeObject[];
})();
const H = (c: string) => c.repeat(64);
const idOf = (o: KubeObject) => {
  const r = refOf(o);
  return `${r.kind}/${r.namespace ?? ""}/${r.name}`;
};

function input(client: FakeCluster, rendered: readonly KubeObject[] = RENDERED): KubeDryRunInput {
  return {
    client,
    rendered,
    namespace: "wardensec",
    cluster_arn: "arn:aws:eks:eu-west-1:111122223333:cluster/prod",
    delivery: "setup",
    release_sha256: H("a"),
    values_sha256: H("b"),
    keeper_values: [],
  };
}

/** A cluster whose dry run answers as the API server does: the live object's own metadata and status carried through. */
class LiveCluster extends FakeCluster {
  override async dryRunApply(rendered: KubeObject, operation?: "apply" | "create"): Promise<DryRunOutcome> {
    const out = await super.dryRunApply(rendered, operation);
    const live = this.live.get(idOf(rendered)) as O | undefined;
    if (!out.ok || live === undefined) return out;
    const body = out.object as O;
    const meta = body.metadata as O;
    const lm = live.metadata as O;
    for (const k of ["resourceVersion", "generation", "finalizers", "ownerReferences"]) {
      if (lm[k] !== undefined) meta[k] = structuredClone(lm[k]);
    }
    // the server keeps the live object's annotations the render does not declare, and sets the ones it does
    const declared = ((rendered.metadata as O).annotations ?? {}) as O;
    meta.annotations = {
      ...(meta.annotations as O | undefined),
      ...Object.fromEntries(Object.entries((lm.annotations as O | undefined) ?? {}).filter(([k]) => !(k in declared))),
    };
    if (Object.keys(meta.annotations as O).length === 0) delete meta.annotations;
    if (live.status !== undefined) body.status = structuredClone(live.status);
    const held = ((lm.managedFields as O[] | undefined) ?? []).filter((m) => m.manager !== FIELD_MANAGER);
    meta.managedFields = [...(meta.managedFields as O[]), ...structuredClone(held)];
    return out;
  }
}

function settled(): LiveCluster {
  const c = new LiveCluster();
  c.put(RENDERED.find((o) => o.kind === "Namespace") as KubeObject);
  for (const o of RENDERED) if (o.kind !== "Namespace") c.put(o);
  return c;
}

const groupOf = (o: KubeObject) => {
  const v = String(o.apiVersion);
  return v.includes("/") ? v.slice(0, v.indexOf("/")) : "";
};

/** Writes what the object's controller writes: a controller's own update to the main resource, under its manager. */
function controllerWrites(
  c: LiveCluster,
  target: KubeObject,
  w: { manager: string; annotations: O; finalizers?: string[]; ownerReferences?: O[]; tick: number },
): void {
  const live = c.live.get(idOf(target)) as O;
  const meta = live.metadata as O;
  const fields: O = {};
  const metaFields: O = {};
  if (Object.keys(w.annotations).length > 0) {
    meta.annotations = { ...(meta.annotations as O | undefined), ...w.annotations };
    metaFields["f:annotations"] = Object.fromEntries(Object.keys(w.annotations).map((k) => [`f:${k}`, {}]));
  }
  if (w.finalizers !== undefined) {
    meta.finalizers = w.finalizers;
    metaFields["f:finalizers"] = Object.fromEntries(w.finalizers.map((f) => [`v:${JSON.stringify(f)}`, {}]));
  }
  if (w.ownerReferences !== undefined) {
    meta.ownerReferences = w.ownerReferences;
    metaFields["f:ownerReferences"] = Object.fromEntries(
      w.ownerReferences.map((r) => [`k:${JSON.stringify({ uid: r.uid })}`, {}]),
    );
  }
  fields["f:metadata"] = metaFields;
  const kept = ((meta.managedFields as O[]) ?? []).filter((m) => m.manager !== w.manager);
  meta.managedFields = [
    ...kept,
    {
      manager: w.manager,
      operation: "Update",
      fieldsType: "FieldsV1",
      fieldsV1: fields,
      time: `2026-11-03T09:00:${String(w.tick).padStart(2, "0")}Z`,
    },
  ];
}

/** What a live cluster does between two reads with nothing changed in the desired state. */
function clusterMoves(c: LiveCluster, tick: number): void {
  for (const [key, live] of c.live) {
    const meta = (live as O).metadata as O;
    meta.resourceVersion = String(1000 + tick * 100 + Math.abs(key.length));
    if (typeof meta.generation === "number") meta.generation += 1;
    const kind = String((live as O).kind);
    if (kind === "Deployment") {
      // a pod rolling: counts and conditions move, the revision annotation is written by the deployment controller
      (live as O).status = {
        observedGeneration: 5 + tick,
        replicas: 2 + (tick % 2),
        updatedReplicas: tick,
        readyReplicas: 1 + (tick % 2),
        conditions: [{ type: "Progressing", lastUpdateTime: `2026-11-03T09:00:0${tick}Z` }],
      };
      controllerWrites(c as LiveCluster, live as KubeObject, {
        manager: "kube-controller-manager",
        annotations: { "deployment.kubernetes.io/revision": String(7 + tick) },
        tick,
      });
    } else if (kind === "TargetGroupBinding") {
      controllerWrites(c, live as KubeObject, {
        manager: "controller",
        annotations: {
          "elbv2.k8s.aws/checkpoint": `checkpoint-${tick}`,
          "elbv2.k8s.aws/checkpoint-timestamp": String(1762155600 + tick),
        },
        finalizers: ["elbv2.k8s.aws/resources"],
        tick,
      });
      (live as O).status = { observedGeneration: tick };
    } else {
      (live as O).status = { observedGeneration: tick, touched: tick };
    }
  }
}

const planOf = async (c: FakeCluster, rendered: readonly KubeObject[] = RENDERED) => {
  const r = await kubeDryRun(input(c, rendered));
  expect(r.ok, JSON.stringify(r.ok ? [] : r.refusals)).toBe(true);
  return r;
};

describe("the plan hash covers what the approver read", () => {
  it("is the same for two plans of one desired state while the controllers write the live objects between the reads", async () => {
    const c = settled();
    const a = await planOf(c);
    clusterMoves(c, 1);
    const b = await planOf(c);
    clusterMoves(c, 2);
    const d = await planOf(c);
    expect(b.kube_plan_sha256).toBe(a.kube_plan_sha256);
    expect(d.kube_plan_sha256).toBe(a.kube_plan_sha256);
    expect(b.plan).toEqual(a.plan);
  });

  it("is the same whether the controllers have written their bookkeeping yet or not", async () => {
    const bare = settled();
    const written = settled();
    clusterMoves(written, 3);
    expect((await planOf(written)).kube_plan_sha256).toBe((await planOf(bare)).kube_plan_sha256);
  });

  it("carries no live resourceVersion, uid, generation, managed field or status", async () => {
    const c = settled();
    clusterMoves(c, 1);
    const r = await planOf(c);
    const text = JSON.stringify(r.plan);
    expect(text).not.toContain("live_resource_version");
    expect(text).not.toMatch(/resourceVersion|managedFields|"status"/);
  });

  it("still changes when the desired state changes", async () => {
    const c = settled();
    const base = await planOf(c);
    const edited = structuredClone(RENDERED) as KubeObject[];
    const dep = edited.find((o) => o.kind === "Deployment") as O;
    const tpl = (dep.spec as O).template as O;
    tpl.metadata ??= {};
    (tpl.metadata as O).annotations = { "wardensec/edited": "1" };
    const after = await planOf(c, edited);
    expect(after.kube_plan_sha256).not.toBe(base.kube_plan_sha256);
  });

  it("still changes when an object's classification changes (a declared field drifted on the live object)", async () => {
    const c = settled();
    const base = await planOf(c);
    const cm = RENDERED.find((o) => o.kind === "ConfigMap") as KubeObject;
    const live = c.live.get(idOf(cm)) as O;
    live.data = { ...(live.data as O), drifted: "yes" };
    const after = await planOf(c);
    expect(after.plan.objects.find((o) => o.kind === "ConfigMap" && o.name === refOf(cm).name)?.action).toBe("modify");
    expect(after.kube_plan_sha256).not.toBe(base.kube_plan_sha256);
  });

  it("changes when an object is created or removed from what the cluster holds", async () => {
    const full = settled();
    const missing = settled();
    const dep = RENDERED.find((o) => o.kind === "CronJob") as KubeObject;
    missing.live.delete(idOf(dep));
    const a = await planOf(full);
    const b = await planOf(missing);
    expect(b.plan.objects.find((o) => o.kind === "CronJob" && o.name === refOf(dep).name)?.action).toBe("create");
    expect(b.kube_plan_sha256).not.toBe(a.kube_plan_sha256);
  });
});

describe("classification does not depend on a controller-written field", () => {
  it("keeps a TargetGroupBinding unchanged when its checkpoint annotation moves between the live read and the dry run", async () => {
    class Racing extends LiveCluster {
      override async get(ref: Parameters<FakeCluster["get"]>[0]) {
        const o = await super.get(ref);
        if (o !== null && o.kind === "TargetGroupBinding") {
          const meta = o.metadata as O;
          meta.annotations = { ...(meta.annotations as O | undefined), "elbv2.k8s.aws/checkpoint": "read-first" };
        }
        return o;
      }
    }
    const quiet = settled();
    const c = new Racing();
    c.put(RENDERED.find((o) => o.kind === "Namespace") as KubeObject);
    for (const o of RENDERED) if (o.kind !== "Namespace") c.put(o);
    const tgb = RENDERED.find((o) => o.kind === "TargetGroupBinding") as KubeObject;
    controllerWrites(c, tgb, {
      manager: "controller",
      annotations: { "elbv2.k8s.aws/checkpoint": "dry-run-later" },
      finalizers: ["elbv2.k8s.aws/resources"],
      tick: 1,
    });
    const r = await planOf(c);
    const o = r.plan.objects.find((x) => x.kind === "TargetGroupBinding");
    expect(o?.action).toBe("unchanged");
    expect(o?.changed_paths).toEqual([]);
    expect(r.kube_plan_sha256).toBe((await planOf(quiet)).kube_plan_sha256);
  });
});

// Each catalogue entry names metadata a controller may hold. Reading it absent, written, and rewritten must give the
// same hash: the approver cannot have read a value a controller writes at its own pace.
describe("every KUBE_CONTROLLER_WRITES entry leaves the hash equal", () => {
  const targetOf = (group: string, kind: string | undefined): KubeObject => {
    const t = RENDERED.find(
      (o) =>
        (kind === undefined || o.kind === kind) && (group === "*" ? o.kind === "Deployment" : groupOf(o) === group),
    );
    if (t === undefined) throw new Error(`the chart renders no object for ${group}/${kind ?? "*"}`);
    return t;
  };

  for (const entry of KUBE_CONTROLLER_WRITES) {
    const name = `${entry.group || "core"}/${entry.kind ?? "*"} by ${entry.managers.join(",")}`;
    it(name, async () => {
      const target = targetOf(entry.group, entry.kind);
      const plans: KubePlan[] = [];
      const shas: string[] = [];
      const c = settled();
      for (const tick of [0, 1, 2]) {
        if (tick > 0) {
          controllerWrites(c, target, {
            manager: entry.managers[0] as string,
            annotations: Object.fromEntries(entry.annotations.map((k) => [k, `value-${tick}`])),
            ...(entry.finalizers ? { finalizers: [`${entry.domain}resources`] } : {}),
            ...(entry.ownerReferences
              ? { ownerReferences: [{ apiVersion: "v1", kind: "ReplicaSet", name: `rs-${tick}`, uid: `uid-${tick}` }] }
              : {}),
            tick,
          });
          (c.live.get(idOf(target)) as O & { metadata: O }).metadata.resourceVersion = String(500 + tick);
        }
        const r = await planOf(c);
        plans.push(r.plan);
        shas.push(r.kube_plan_sha256);
      }
      expect(shas[1]).toBe(shas[0]);
      expect(shas[2]).toBe(shas[0]);
      expect(plans[2]).toEqual(plans[0]);
    });
  }
});
