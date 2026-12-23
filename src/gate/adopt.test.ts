import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";
import type { InstallParamValue } from "../authority/kernel/fold.js";
import { readChart } from "../chart/render.js";
import type { KubeObject } from "../install/kube/client.js";
import { esoNotReconcilingSentence, SETTLE_WAIT_MS } from "../install/kube/controllers.js";
import { CACHE, CHART_SHA, CHART_TGZ, CLUSTER, stageAccess, world } from "./__fixtures__/adopt-world.js";
import {
  ChartArchiveError,
  chartFilesOf,
  deliveryOf,
  driveRelease,
  GITOPS_PARAM,
  gateObjects,
  narrowRelease,
  readDryRunAnswer,
  WINDOW_CODES,
} from "./adopt.js";
import { appliedKey } from "./kube/apply.js";
import { type GateRender, KUBE_PLANS_PREFIX, RENDERS_PREFIX } from "./kube/hands.js";
import { ownershipObjectName } from "./kube/ownership-notice.js";
import { foreignManagers } from "./kube/plan.js";

// An adopted release is delivered without a fork, through the hands that exist: the gate renders with its own values
// (resolveChartValues) and the release's chart, writes the render, has the hands dry-run it, writes their plan, and
// applies it by union then narrow. Images come by digest from the gate's pull-through cache. Each install has one
// delivery, and the gate never writes an object another field manager delivers.

type O = Record<string, unknown>;
const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const param = (name: string, value: string): InstallParamValue => ({
  stack: "hub",
  name,
  value_sha256: sha(value),
  by: null,
  until_ms: null,
  shown: value,
});
const live = (w: Awaited<ReturnType<typeof world>>, kind: string) =>
  [...w.cluster.live.values()].filter((o) => o.kind === kind);
const imageOf = (o: KubeObject) =>
  ((((o.spec as O).template as O).spec as O).containers as O[]).map((c) => c.image as string);

describe("one delivery per install, from the signed install.params", () => {
  it("is setup by default and gitops exactly when a GitOps service account is signed", () => {
    expect(deliveryOf([])).toBe("setup");
    expect(deliveryOf([param(GITOPS_PARAM, "")])).toBe("setup");
    expect(deliveryOf([param("OwnerEmail", "a@b.example")])).toBe("setup");
    expect(deliveryOf([param(GITOPS_PARAM, "argocd:argocd-application-controller")])).toBe("gitops");
  });

  it("gives the install service every object under setup, and the cluster-scoped ones and ConfigMaps under gitops", () => {
    const objs: KubeObject[] = [
      { apiVersion: "v1", kind: "Namespace", metadata: { name: "wardensec" } },
      { apiVersion: "v1", kind: "ConfigMap", metadata: { name: "c", namespace: "wardensec" } },
      { apiVersion: "apps/v1", kind: "Deployment", metadata: { name: "d", namespace: "wardensec" } },
    ];
    expect(gateObjects(objs, "setup")).toHaveLength(3);
    expect(gateObjects(objs, "gitops").map((o) => o.kind)).toEqual(["Namespace", "ConfigMap"]);
  });
});

describe("the release's chart, from its archive only", () => {
  it("reads the packed chart's files, the same ones the chart directory holds", () => {
    const files = chartFilesOf(CHART_TGZ, CHART_SHA);
    const dir = readChart(fileURLToPath(new URL("../../charts/wardensec", import.meta.url)));
    // The release packs YAML without its comments, so Chart.yaml is the same document, not the same bytes.
    expect(parse(files.chartYaml)).toEqual(parse(dir.chartYaml));
    expect(files.schemaJson).toBe(dir.schemaJson);
    expect([...files.templates.keys()]).toEqual([...dir.templates.keys()]);
  });

  it("refuses an archive that is not the release's chart", () => {
    expect(() => chartFilesOf(CHART_TGZ, "0".repeat(64))).toThrow(ChartArchiveError);
  });
});

describe("the install service's render (production caller of resolveChartValues)", () => {
  it("refuses both workload profiles before rendering an External Secrets controller in Warden's namespace", async () => {
    const w = await world();
    w.env = (env) => {
      env.keeper.esoServiceAccount = "system:serviceaccount:wardensec:eso";
    };
    expect(await w.deps.render(w.releases.next.sha, "setup")).toMatchObject({
      ok: false,
      code: "GATE_PARAM_NOT_READ",
      detail: expect.stringContaining("config.yaml admission.controllers.external_secrets"),
    });
  });

  it("renders from the install service's own values, every workload on the release's digest from the image cache", async () => {
    const w = await world();
    const r = await w.deps.render(w.releases.next.sha, "setup");
    if (!r.ok) throw new Error(r.detail);
    expect(r.render.cluster_arn).toBe(CLUSTER);
    expect(r.render.delivery).toBe("setup");
    const deployments = r.render.objects.filter((o) => o.kind === "Deployment");
    expect(deployments.length).toBeGreaterThan(0);
    for (const d of deployments) {
      for (const image of imageOf(d)) expect(image).toBe(`${CACHE}@${w.index.get(w.releases.next.sha)}`);
    }
  });

  it("refuses a render whose values cannot all be read, naming what is missing and no value", async () => {
    const w = await world();
    w.env = (e) => {
      delete e.estate["eks.kubernetesMinor"];
    };
    const r = await w.deps.render(w.releases.next.sha, "setup");
    expect(r).toMatchObject({ ok: false, code: "GATE_PARAM_NOT_READ" });
    expect(r.ok ? "" : r.detail).toContain("not read: eks.kubernetesMinor");
  });

  it("refuses values that deliver otherwise than the install's one delivery", async () => {
    const w = await world();
    w.env = (e) => {
      e.keeper.gitopsServiceAccount = "argocd:argocd-application-controller";
    };
    expect(await w.deps.render(w.releases.next.sha, "setup")).toMatchObject({ ok: false, code: "GATE_KUBE_REFUSED" });
    const g = await w.deps.render(w.releases.next.sha, "gitops");
    expect(g.ok && g.render.objects.some((o) => o.kind === "Deployment")).toBe(false);
  });
});

describe("Adopt delivers through the executor: kube.plan, then kube.apply union and narrow", () => {
  it("writes the render and the plan under gate/, applies the union, and narrows only after it", async () => {
    const w = await world();
    await stageAccess(w, w.releases.next.sha, "setup");
    const d = await driveRelease(w.deps, w.releases.next.sha, "setup");
    if (!d.ok) throw new Error(`${d.code} ${d.detail}`);
    expect(w.stackCalls).toEqual([w.releases.next.sha]);
    const keys = [...w.bucket.objects.keys()];
    expect(keys.filter((k) => k.startsWith(RENDERS_PREFIX))).toHaveLength(1);
    expect(keys.filter((k) => k.startsWith(KUBE_PLANS_PREFIX))).toEqual([
      `${KUBE_PLANS_PREFIX}${d.kube_plan_sha256}.json`,
    ]);
    expect(w.bucket.objects.has(appliedKey(d.kube_plan_sha256))).toBe(true);
    // The head sent hashes and phases only; every object came from what the gate wrote.
    for (const p of w.invokes) expect(Object.keys(JSON.parse(p)).sort()).not.toContain("objects");
    const deployments = live(w, "Deployment");
    expect(deployments.length).toBeGreaterThan(0);
    for (const dep of deployments) expect(imageOf(dep)[0]?.startsWith(`${CACHE}@sha256:`)).toBe(true);
    const n = await narrowRelease(w.deps, d.kube_plan_sha256);
    expect(n).toEqual({ ok: true, kube_plan_sha256: d.kube_plan_sha256 });
  });

  it("stops at a refused stack before the chart is planned", async () => {
    const w = await world();
    w.stackRefusals.set(w.releases.next.sha, ["GATE_TEMPLATE_FOREIGN"]);
    expect(await driveRelease(w.deps, w.releases.next.sha, "setup")).toMatchObject({
      ok: false,
      code: "GATE_TEMPLATE_FOREIGN",
    });
    expect(w.invokes).toEqual([]);
    expect(w.cluster.calls.filter((c) => c.startsWith("APPLY "))).toEqual([]);
  });

  it("says a stack the deploy window held back was not refused, moves nothing, and leaves it to the next ring", async () => {
    expect(WINDOW_CODES).toEqual(["GATE_DEPLOY_WINDOW_BUSY", "GATE_DEPLOY_NOT_SETTLED"]);
    for (const code of WINDOW_CODES) {
      const w = await world();
      w.stackRefusals.set(w.releases.next.sha, [code]);
      expect(await driveRelease(w.deps, w.releases.next.sha, "setup")).toEqual({
        ok: false,
        code,
        detail: "the deploy window did not open for a stack of the release; the next ring delivers it again",
        kube_plan_sha256: null,
      });
      expect(w.invokes).toEqual([]);
    }
    const w = await world();
    w.stackRefusals.set(w.releases.next.sha, ["GATE_TEMPLATE_FOREIGN"]);
    expect(await driveRelease(w.deps, w.releases.next.sha, "setup")).toMatchObject({
      detail: "a stack of the release was refused",
    });
  });

  it("takes no deploy-window code from the hands' dry run: the executor never open the window", () => {
    const h = "c".repeat(64);
    const answer = (code: string) =>
      readDryRunAnswer(
        { op: "dryrun", render_sha256: h, ok: false, refusals: [{ code, detail: "d" }], fenced: [] },
        {} as GateRender,
        h,
      );
    expect(answer("GATE_KUBE_REFUSED")).toEqual({
      ok: false,
      refusals: [{ code: "GATE_KUBE_REFUSED", detail: "d" }],
      fenced: [],
    });
    for (const code of WINDOW_CODES) {
      expect(answer(code)).toEqual({
        ok: false,
        refusals: [{ code: "GATE_KUBE_REFUSED", detail: "the executor refused in a shape the head does not take" }],
        fenced: [],
      });
    }
  });

  it("moves no stack for a release whose chart cannot be rendered with the install service's values", async () => {
    const w = await world();
    w.env = (env) => {
      // the documents are derived from the gate's reads, so an unread hub output stops the render (the gate takes no
      // env.docs.config).
      delete (env.outputs.hub as Record<string, string>).StateBucketName;
    };
    expect(await driveRelease(w.deps, w.releases.next.sha, "setup")).toMatchObject({
      ok: false,
      code: "GATE_PARAM_NOT_READ",
      kube_plan_sha256: null,
    });
    expect(w.stackCalls).toEqual([]);
    expect(w.invokes).toEqual([]);
  });

  it("under gitops applies no workload: the customer's pipeline delivers those", async () => {
    const w = await world();
    const signed = await w.deps.render(w.releases.next.sha, "setup");
    if (!signed.ok) throw new Error(signed.detail);
    const scanner = signed.render.objects.find((o) => o.kind === "CronJob" && (o.metadata as O).name === "wardensec");
    if (!scanner) throw new Error("missing signed GitOps scanner schedule");
    // The customer's pipeline owns this schedule. The gate uses it only for its dry-run CREATE proof.
    w.cluster.put(scanner);
    w.env = (e) => {
      e.keeper.gitopsServiceAccount = "argocd:argocd-application-controller";
    };
    await stageAccess(w, w.releases.next.sha, "gitops");
    const d = await driveRelease(w.deps, w.releases.next.sha, "gitops");
    if (!d.ok) throw new Error(`${d.code} ${d.detail}`);
    expect(w.cluster.calls.filter((c) => c === "APPLY CronJob/wardensec/wardensec")).toEqual([]);
    expect(live(w, "Deployment")).toEqual([]);
    expect(live(w, "ValidatingAdmissionPolicy").length).toBeGreaterThan(0);
  });
});

// The cluster controllers' codes come from the hands and are the adopt path's own: a dry run the load balancer
// controller's webhook refused, and a union no controller acted on, stop the delivery with that code and sentence.
describe("Adopt takes the cluster controllers' codes from the hands", () => {
  it("stops at the plan with GATE_KUBE_LBC_WEBHOOK_UNREACHABLE when the controller's webhook does not answer", async () => {
    const w = await world();
    const r = await w.deps.render(w.releases.next.sha, "setup");
    if (!r.ok) throw new Error(r.detail);
    w.cluster.put(r.render.objects.find((o) => o.kind === "Namespace") as KubeObject);
    const webhook = "vtargetgroupbinding.elbv2.k8s.aws";
    w.cluster.refusals.set("TargetGroupBinding/wardensec/wardensec-console", {
      ok: false,
      why: "webhook_unreachable",
      status: 500,
      reason: "InternalError",
      webhook,
      fenced: `Internal error occurred: failed calling webhook "${webhook}": no endpoints available for service "aws-load-balancer-webhook-service"`,
    });
    await stageAccess(w, w.releases.next.sha, "setup");
    expect(await driveRelease(w.deps, w.releases.next.sha, "setup")).toEqual({
      ok: false,
      code: "GATE_KUBE_LBC_WEBHOOK_UNREACHABLE",
      // The webhook selects the diagnosis; the refusal names the new object and never the webhook or the server's text.
      detail: `The admission request was refused (500 InternalError) because the AWS Load Balancer Controller did not answer. Object ${ownershipObjectName({ kind: "TargetGroupBinding", namespace: "wardensec", name: "wardensec-console" })}.`,
      kube_plan_sha256: null,
    });
    expect(w.cluster.calls.filter((c) => c.startsWith("APPLY "))).toEqual([]);
    expect(w.measured).toEqual([]);
  });

  it("stops after a union no controller acts on with its code, hands the head the measurement, and records no union", async () => {
    const w = await world();
    w.cluster.controllers = "none";
    const before = w.clock.now;
    await stageAccess(w, w.releases.next.sha, "setup");
    const d = await driveRelease(w.deps, w.releases.next.sha, "setup");
    const waited = SETTLE_WAIT_MS / 1000;
    expect(d).toMatchObject({
      ok: false,
      code: "GATE_KUBE_ESO_NOT_RECONCILING",
      detail: esoNotReconcilingSentence("SecretStore wardensec-sm", waited),
    });
    const kube_plan_sha256 = d.kube_plan_sha256 as string;
    expect(w.measured).toEqual([
      {
        kube_plan_sha256,
        m: {
          waited_s: waited,
          eso: { state: "not_reconciling", object: "SecretStore wardensec-sm", reason: null },
          lbc: { state: "not_reconciling", object: "TargetGroupBinding wardensec-console", reason: null },
        },
      },
    ]);
    // The hands' wait spent their injected clock, all of it, and no more.
    expect(w.clock.now - before).toBe(SETTLE_WAIT_MS);
    expect(w.bucket.objects.has(appliedKey(kube_plan_sha256))).toBe(false);
    expect(await narrowRelease(w.deps, kube_plan_sha256)).toMatchObject({ ok: false, code: "GATE_KUBE_PLAN_FOREIGN" });
  });

  // Both controllers uninstalled after an adoption, their CRDs and objects left: the next union leaves the SecretStore,
  // ExternalSecrets and binding as they were, so their status is the one written for the earlier union.
  it("measures nothing a union left as it was, so status from an earlier union never reads as settled", async () => {
    const w = await world();
    await stageAccess(w, w.releases.old.sha, "setup");
    const first = await driveRelease(w.deps, w.releases.old.sha, "setup");
    if (!first.ok) throw new Error(`${first.code} ${first.detail}`);
    w.cluster.controllers = "none";
    await stageAccess(w, w.releases.next.sha, "setup", w.releases.old.sha);
    const d = await driveRelease(w.deps, w.releases.next.sha, "setup", w.releases.old.sha);
    if (!d.ok) throw new Error(`${d.code} ${d.detail}`);
    expect(w.measured.at(-1)).toEqual({
      kube_plan_sha256: d.kube_plan_sha256,
      m: {
        waited_s: 0,
        eso: { state: "unmeasured", object: null, reason: null },
        lbc: { state: "unmeasured", object: null, reason: null },
      },
    });
  });

  it("delivers a union both controllers acted on, the measurement settled and handed to the head", async () => {
    const w = await world();
    await stageAccess(w, w.releases.next.sha, "setup");
    const d = await driveRelease(w.deps, w.releases.next.sha, "setup");
    if (!d.ok) throw new Error(`${d.code} ${d.detail}`);
    expect(w.measured).toEqual([
      {
        kube_plan_sha256: d.kube_plan_sha256,
        m: {
          waited_s: 0,
          eso: { state: "settled", object: null, reason: null },
          lbc: { state: "settled", object: null, reason: null },
        },
      },
    ]);
  });
});

describe("the install service refuses kube.apply on an object another field manager delivers (red team 22)", () => {
  it("names server-side appliers and known delivery tools, never the install service or a controller's update", () => {
    const obj = (entries: O[]): KubeObject => ({
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: { name: "x", namespace: "wardensec", managedFields: entries },
    });
    expect(foreignManagers(null)).toEqual([]);
    expect(foreignManagers(obj([{ manager: "wardensec-gate", operation: "Apply" }]))).toEqual([]);
    expect(foreignManagers(obj([{ manager: "kube-controller-manager", operation: "Update" }]))).toEqual([]);
    expect(
      foreignManagers(
        obj([
          { manager: "argocd-controller", operation: "Apply" },
          { manager: "helm", operation: "Update" },
          { manager: "a b\nc", operation: "Apply" },
        ]),
      ),
    ).toEqual(["(unprintable manager)", "argocd-controller", "helm"]);
  });

  it("does not count a status-subresource writer as a delivery, and still names a manager that owns a spec field", () => {
    const vap = (entries: O[]): KubeObject => ({
      apiVersion: "admissionregistration.k8s.io/v1",
      kind: "ValidatingAdmissionPolicy",
      metadata: { name: "wardensec-images", managedFields: entries },
    });
    const ours: O = {
      manager: "wardensec-gate",
      operation: "Apply",
      fieldsType: "FieldsV1",
      fieldsV1: { "f:spec": { "f:failurePolicy": {} } },
    };
    const apiserver: O = {
      manager: "validatingadmissionpolicy-status",
      operation: "Apply",
      subresource: "status",
      fieldsType: "FieldsV1",
      fieldsV1: { "f:status": { "f:observedGeneration": {}, "f:typeChecking": {} } },
    };
    expect(foreignManagers(vap([ours, apiserver]))).toEqual([]);
    // Any manager, whatever its operation, writing only the status subresource delivers nothing.
    expect(foreignManagers(vap([ours, { ...apiserver, manager: "some-controller", operation: "Update" }]))).toEqual([]);
    // A stranger that owns a spec field stays foreign, beside the status writer.
    const stranger: O = {
      manager: "kubectl-stranger",
      operation: "Apply",
      fieldsType: "FieldsV1",
      fieldsV1: { "f:spec": { "f:validations": {} } },
    };
    expect(foreignManagers(vap([ours, apiserver, stranger]))).toEqual(["kubectl-stranger"]);
    // The same manager name owning a spec field (no status subresource) is not excused by its name.
    expect(
      foreignManagers(
        vap([ours, { ...apiserver, subresource: undefined, fieldsV1: { "f:spec": { "f:validations": {} } } }]),
      ),
    ).toEqual(["validatingadmissionpolicy-status"]);
    // A Deployment whose status the kube-controller-manager owns passes, with or without the recorded subresource.
    const deploy = (e: O): KubeObject => ({
      apiVersion: "apps/v1",
      kind: "Deployment",
      metadata: { name: "d", namespace: "wardensec", managedFields: [ours, e] },
    });
    const kcm: O = {
      manager: "kube-controller-manager",
      operation: "Update",
      subresource: "status",
      fieldsType: "FieldsV1",
      fieldsV1: { "f:status": { "f:availableReplicas": {} } },
    };
    expect(foreignManagers(deploy(kcm))).toEqual([]);
    expect(foreignManagers(deploy({ ...kcm, subresource: undefined }))).toEqual([]);
    // Written as a server-side apply on an older record with a spec field: foreign.
    expect(
      foreignManagers(
        deploy({ ...kcm, subresource: undefined, operation: "Apply", fieldsV1: { "f:status": {}, "f:spec": {} } }),
      ),
    ).toEqual(["kube-controller-manager"]);
  });

  it("applies over a live policy the API server's controller already wrote the status of", async () => {
    const w = await world();
    const r = await w.deps.render(w.releases.next.sha, "setup");
    if (!r.ok) throw new Error(r.detail);
    const pol = r.render.objects.find((o) => o.kind === "ValidatingAdmissionPolicy") as KubeObject | undefined;
    if (pol === undefined) throw new Error("no policy in the render: " + r.render.objects.map((o) => o.kind).join(","));
    const ns = r.render.objects.find((o) => o.kind === "Namespace") as KubeObject;
    w.cluster.put(ns);
    w.cluster.put(pol, (body) => {
      ((body.metadata as O).managedFields as O[]).push({
        manager: "validatingadmissionpolicy-status",
        operation: "Apply",
        subresource: "status",
        fieldsType: "FieldsV1",
        fieldsV1: { "f:status": { "f:observedGeneration": {} } },
      });
    });
    const d = await driveRelease(w.deps, w.releases.next.sha, "setup");
    expect(d.ok ? "" : d.detail).not.toContain("another field manager");
  });

  it("stops before any write when a live object the render holds is applied by a GitOps controller", async () => {
    const w = await world();
    const r = await w.deps.render(w.releases.next.sha, "setup");
    if (!r.ok) throw new Error(r.detail);
    const ns = r.render.objects.find((o) => o.kind === "Namespace") as KubeObject;
    const cm = r.render.objects.find((o) => o.kind === "ConfigMap") as KubeObject;
    w.cluster.put(ns);
    w.cluster.put(cm, (body) => {
      ((body.metadata as O).managedFields as O[]).push({
        manager: "argocd-controller",
        operation: "Apply",
        fieldsType: "FieldsV1",
        fieldsV1: {},
      });
    });
    await stageAccess(w, w.releases.next.sha, "setup");
    const d = await driveRelease(w.deps, w.releases.next.sha, "setup");
    expect(d).toMatchObject({ ok: false, code: "GATE_KUBE_FOREIGN_MANAGER" });
    expect(d.ok ? "" : d.detail).toContain("argocd-controller");
    expect(w.cluster.calls.filter((c) => c.startsWith("APPLY "))).toEqual([]);
  });
});

it("review proof: EKS binds the bootstrap secret to the base install before rendering", async () => {
  const w = await world();
  w.env = (env) => {
    const values = JSON.parse(env.outputs.edge?.ValuesForRender ?? "");
    values.setup_secret_name = "wardensec/bcdefghi/bootstrap-operator";
    env.outputs.edge = { ValuesForRender: JSON.stringify(values) };
  };
  expect(await w.deps.render(w.releases.next.sha, "setup")).toMatchObject({
    ok: false,
    code: "GATE_PARAM_NOT_READ",
    detail: expect.stringContaining("setup_secret_name"),
  });
  expect(w.invokes).toEqual([]);
});
