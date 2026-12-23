import { readFileSync, writeFileSync } from "node:fs";
import { createServer as createHttpsServer } from "node:https";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Transport } from "../../awslite/http.js";
import { chartValues, readChart, renderChart } from "../../chart/render.js";
import { chartObjects } from "../../footprint/__fixtures__/uninstall.js";
import {
  type ChartCapture,
  capturedEdits,
  chartCaptureKey,
  chartKey,
  stableNativeResponse,
  uninstallChartClient,
} from "../../install/__fixtures__/uninstall-chart.js";
import { type KubeKind, type KubeRef, refOf } from "../../install/kube/address.js";
import {
  type ImageGeneration,
  listOutgoingGeneration,
  selectedImages,
} from "../../install/kube/admission-generations.js";
import { KubeClient, type KubeObject } from "../../install/kube/client.js";
import {
  controllerRefusals,
  ESO_KINDS,
  esoNotReconcilingSentence,
  LBC_KINDS,
  lbcNotReconcilingSentence,
  type MeasuredRef,
  measureControllers,
  summaryOf,
} from "../../install/kube/controllers.js";
import { EXTERNAL_SECRETS, LOAD_BALANCER_CONTROLLER, readServedApis } from "../../install/kube/prerequisites.js";
import { type ApiServer, envtestPlan, type Identity, repositoryPins, startApiServer } from "../../testing/apiserver.js";
import { BUILT_IN, Bucket, hex, indexText, release, stock } from "../__fixtures__/stocked.js";
import { cacheRepositoryOf } from "../pullthrough.js";
import { verifyStocked } from "../release-load.js";
import { IMAGES_POLICY, imagesBySa, kubeApply } from "./apply.js";
import { CLUSTER_KEY, createHands, type GateRender, kubePlanKey, renderKey, rolloutRole } from "./hands.js";
import { birthOf, ownCreatedObjects, renderedObjectSha256 } from "./ownership.js";
import { creationFields, creationFieldsDigest } from "./ownership-fields.js";
import { ownershipObjectName } from "./ownership-notice.js";
import {
  ADMINISTRATOR_KINDS,
  adoptionProof,
  CONTENT_ADDRESSED_CONFIG,
  findUndeclared,
  type KubeDryRunInput,
  kubeDryRun,
  unfinishedCreateUid,
} from "./plan.js";

// The full plan and apply
// against the pinned local API server (src/testing/apiserver.ts) as group wardensec-gate, through the hands' own
// client and TLS transport: dry run, apply, re-run is UNCHANGED, NOT OURS untouched, union then narrow, bodies sent as
// JSON. The first apply holds the bootstrap access (GateBootstrap=yes: cluster-admin for the group, 3.15.3); it is then
// removed, as A12 does, and everything after runs on the chart's own RBAC.
//
// The local server has no controllers, so nothing settles here: settling is the head's `status` (3.14 step 7). It
// serves no CRDs either, so the external-secrets and load balancer controller kinds are left out of the render until
// the last cases. Those add the controllers' own CRDs (__fixtures__/controller-crds.json: external-secrets 2.12.0 and
// the load balancer controller 3.6.0 chart, descriptions and unused providers left out, schema defaults kept) and the
// load balancer controller's mutating webhook as its 3.6.0 source has it, and nothing that reconciles.
//
// The foreign-plan cases: the hands, through the same client, take hashes only and re-derive the plan from
// gate-written objects (an in-memory release bucket here); a plan whose render pointer names another render and a
// replayed plan the cluster does not give now are refused, and nothing is written.

const ROOT = fileURLToPath(new URL("../../..", import.meta.url));
const CHART = readChart(join(ROOT, "charts", "wardensec"));
const TAGGED_CHART =
  process.env.WD_TEST_PREDECESSOR_CHART === undefined ? null : readChart(process.env.WD_TEST_PREDECESSOR_CHART);
// The gate stack's image cache for the cluster the hands are told is theirs: the hands run nothing else, and a union
// carries a running reference only from the target's own repository.
const ARN = "arn:aws:eks:eu-west-1:111122223333:cluster/envtest";
const REPO = cacheRepositoryOf(ARN) as string;
const RUNNING = `${REPO}@sha256:${"1".repeat(64)}`;
const TARGET = `${REPO}@sha256:${"2".repeat(64)}`;
const CRD_KINDS = new Set(["ExternalSecret", "SecretStore", "TargetGroupBinding"]);
const GATE: Identity = { user: "wardensec-gate", groups: ["wardensec-gate"] };
function legacyImages(obj: KubeObject): KubeObject {
  const copy = structuredClone(obj);
  const metadata = copy.metadata as { annotations?: Record<string, string> };
  if (copy.kind === "ValidatingAdmissionPolicy" && metadata.annotations?.["wardensec.ai/case-notice-writer"]) {
    delete metadata.annotations["wardensec.ai/case-notice-writer"];
    if (Object.keys(metadata.annotations).length === 0) delete metadata.annotations;
  }
  if (copy.kind === "CronJob") {
    const spec = copy.spec as {
      jobTemplate: { spec: { template: { spec: { containers: { env?: { name: string }[] }[] } } } };
    };
    for (const c of spec.jobTemplate.spec.template.spec.containers) {
      if (c.env !== undefined) c.env = c.env.filter((v) => !v.name.startsWith("WARDEN_CASE_NOTICE_"));
    }
  }
  return copy;
}

const H = (c: string) => c.repeat(64);

const CONSOLE_TG =
  "arn:aws:elasticloadbalancing:eu-west-1:111122223333:targetgroup/wardensec-edge-con-aaaaaaaa/0123456789abcdef";

type O = Record<string, unknown>;
const generation = (ref: string) =>
  ref === RUNNING ? H("1") : ref === TARGET ? H("2") : (ref.split("@sha256:")[1] as string);
function values(ref: string, chart = CHART, sha = generation(ref)): O {
  const v = structuredClone(chartValues(chart)) as O;
  (v.genesis as O).releaseSha256 = sha;
  (v.image as O).ref = ref;
  ((v.console as O).loadBalancer as O).targetGroupArnPrefix = CONSOLE_TG.slice(0, -16);
  (v.admission as O).allowedImageRefsBySa = {
    wardensec: [ref],
    "wardensec-console": [ref],
    "wardensec-egress": [ref],
  };
  return v;
}
function render(ref: string, writer = false, sha = generation(ref)): KubeObject[] {
  const chart = writer ? CHART : (TAGGED_CHART ?? CHART);
  const objects = renderChart(chart, values(ref, chart, sha)).objects as KubeObject[];
  return (writer ? objects : objects.map(legacyImages)).filter((o) => !CRD_KINDS.has(String(o.kind)));
}
/** The whole render, the console's TargetGroupBinding on: every object of both controllers' kinds included. */
function renderWhole(ref: string, sha = generation(ref)): KubeObject[] {
  const v = values(ref, CHART, sha);
  (v.console as O).loadBalancer = {
    ...((v.console as O).loadBalancer as O),
    targetGroupBinding: true,
    targetGroupArn: CONSOLE_TG,
    vpcId: CONSOLE_VPC,
  };
  return (renderChart(CHART, v).objects as KubeObject[]).map(legacyImages);
}

const CONTROLLER_CRDS = JSON.parse(
  readFileSync(new URL("./__fixtures__/controller-crds.json", import.meta.url), "utf8"),
) as KubeObject[];
const CONSOLE_VPC = "vpc-0123456789abcdef0";
// What DescribeTargetGroups says of the console's target group: the webhook fills each field the object leaves out.
const CONSOLE_TG_FACTS: Readonly<Record<string, string>> = {
  targetType: "ip",
  ipAddressType: "ipv4",
  vpcID: CONSOLE_VPC,
  targetGroupProtocol: "HTTP",
};
type Review = { request: { uid: string; operation: string; object: { spec?: O } } };
function reviewAnswer(review: Review): O {
  const { uid, operation, object } = review.request;
  const spec = object.spec ?? {};
  const patch =
    operation !== "CREATE"
      ? []
      : Object.entries(CONSOLE_TG_FACTS)
          .filter(([k]) => spec[k] === undefined || spec[k] === "")
          .map(([k, value]) => ({ op: "add", path: `/spec/${k}`, value }));
  const response: O = { uid, allowed: true };
  if (patch.length > 0) {
    response.patchType = "JSONPatch";
    response.patch = Buffer.from(JSON.stringify(patch)).toString("base64");
  }
  return { apiVersion: "admission.k8s.io/v1", kind: "AdmissionReview", response };
}
async function lbcMutator(pair: { cert: string; key: string }): Promise<{ config: KubeObject; close: () => void }> {
  const hook = createHttpsServer({ cert: pair.cert, key: pair.key }, (req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify(reviewAnswer(JSON.parse(Buffer.concat(chunks).toString("utf8")) as Review)));
    });
  });
  await new Promise<void>((resolve) => hook.listen(0, "127.0.0.1", resolve));
  const { port } = hook.address() as AddressInfo;
  const config: KubeObject = {
    apiVersion: "admissionregistration.k8s.io/v1",
    kind: "MutatingWebhookConfiguration",
    metadata: { name: "envtest-lbc-mutator" },
    webhooks: [
      {
        name: "mtargetgroupbinding.elbv2.k8s.aws",
        admissionReviewVersions: ["v1"],
        sideEffects: "None",
        failurePolicy: "Fail",
        clientConfig: {
          url: `https://127.0.0.1:${port}/mutate-elbv2-k8s-aws-v1beta1-targetgroupbinding`,
          caBundle: Buffer.from(pair.cert).toString("base64"),
        },
        rules: [
          {
            apiGroups: ["elbv2.k8s.aws"],
            apiVersions: ["v1beta1"],
            operations: ["CREATE", "UPDATE"],
            resources: ["targetgroupbindings"],
          },
        ],
      },
    ],
  };
  return { config, close: () => hook.close() };
}
// Every case measures the apply that creates the controllers' objects.
const controllerRefs = (objects: readonly KubeObject[]): MeasuredRef[] =>
  objects
    .filter((o) => [...ESO_KINDS, ...LBC_KINDS].includes(String(o.kind)))
    .map((o) => {
      const meta = o.metadata as { name: string; namespace: string };
      const ref: KubeRef = {
        apiVersion: String(o.apiVersion),
        kind: o.kind as KubeKind,
        namespace: meta.namespace,
        name: meta.name,
      };
      return { ...ref, change: "created" };
    });

async function administratorManifest(server: ApiServer, objects: readonly KubeObject[], previous?: ImageGeneration) {
  const admin = new KubeClient(server.clientOptions({ user: "envtest-admin", groups: ["system:masters"] }));
  for (const kind of [
    "Namespace",
    "ClusterRole",
    "ClusterRoleBinding",
    "Role",
    "RoleBinding",
    "ValidatingAdmissionPolicy",
    "ValidatingAdmissionPolicyBinding",
  ]) {
    for (const obj of objects.filter((o) => o.kind === kind)) {
      const desired = listOutgoingGeneration(structuredClone(obj), previous);
      const ref = refOf(desired);
      const live = await admin.get(ref);
      if (kind === "Namespace") {
        if (live) continue;
        delete (desired.metadata as O).annotations;
      }
      if (!live) {
        expect(await admin.createAccessObject(desired)).not.toBeNull();
        continue;
      }
      if (!findUndeclared(ref.kind, desired, live).length) continue;
      const meta = live.metadata as { uid: string; resourceVersion: string };
      await admin.replaceAccessObject(desired, meta.uid, meta.resourceVersion);
    }
  }
  const selection = objects.find((o) => o.kind === "Namespace");
  if (!selection) throw new Error("missing namespace");
  const gate = new KubeClient(server.clientOptions(GATE));
  await server.eventually(async () => ((await gate.dryRunApply(selection)).ok ? true : undefined));
}
async function createReviewed(client: KubeClient, desired: KubeObject) {
  const declared = await client.dryRunApply(desired);
  const planned = await client.dryRunApply(desired, "create");
  const proof = declared.ok && planned.ok ? creationFields(desired, declared.object, planned.object) : null;
  if (!proof) throw new Error("the test create has no verified ownership");
  const created = await client.create(desired);
  const birth = created.ok ? birthOf(refOf(desired), created.object, proof) : null;
  if (!birth) throw new Error("the test create returned no verified identity");
  return birth;
}

const plan = envtestPlan();
describe.skipIf(plan.mode === "skip")(
  `the hands' plan and apply on a local API server${plan.mode === "skip" ? ` [skipped: ${plan.reason}]` : ""}`,
  () => {
    let server: ApiServer;
    let client: KubeClient;
    const sent: { method: string; query: string; contentType: string | undefined; body: string }[] = [];
    let previous: ImageGeneration | undefined;
    const input = (rendered: readonly KubeObject[]): KubeDryRunInput => ({
      client,
      rendered,
      namespace: "wardensec",
      cluster_arn: ARN,
      delivery: "setup",
      release_sha256:
        (rendered.find((o) => o.kind === "Namespace")?.metadata as { annotations?: Record<string, string> })
          ?.annotations?.["wardensec.ai/current-generation"] ?? H("a"),
      ...(previous ? { previousRelease: previous.sha256, predecessorRef: previous.image } : {}),
      values_sha256: H("b"),
      keeper_values: [],
    });
    const planned = async (rendered: readonly KubeObject[]) => {
      const r = await kubeDryRun(input(rendered));
      expect(r.ok, JSON.stringify(r.ok ? [] : [r.refusals, r.fenced]).slice(0, 4000)).toBe(true);
      return r;
    };
    const apply = async (
      rendered: readonly KubeObject[],
      p: Awaited<ReturnType<typeof planned>>,
      phase: "union" | "narrow",
      predecessorRef?: string,
    ) => {
      const result = await kubeApply({
        ...input(rendered),
        client,
        plan: p.plan,
        kube_plan_sha256: p.kube_plan_sha256,
        phase,
        ...(predecessorRef === undefined ? {} : { predecessorRef }),
        scannerWorkloads: () => client.rolloutObjects("wardensec"),
      });
      if (result.births) {
        const saved = JSON.parse(JSON.stringify(result.births)) as typeof result.births;
        expect(await ownCreatedObjects(client, p.plan, rendered, saved, () => undefined)).toBeNull();
      }
      return result;
    };
    const liveImages = async () => {
      const r = await server.get("admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicy", IMAGES_POLICY);
      const ns = await server.get("v1", "Namespace", "wardensec");
      return r.status === 200 && ns.status === 200
        ? selectedImages((r.body as KubeObject).spec, ((ns.body as KubeObject).metadata as O).annotations)
        : null;
    };
    beforeAll(async () => {
      server = await startApiServer();
      const opts = server.clientOptions(GATE);
      const recording: Transport = (req) => {
        sent.push({
          method: req.method,
          query: req.queryString,
          contentType: req.headers["content-type"],
          body: req.body.toString("utf8"),
        });
        return opts.transport(req);
      };
      client = new KubeClient({ ...opts, transport: recording });
      await administratorManifest(server, render(RUNNING));
    }, 120_000);
    let closeMutator: (() => void) | undefined;
    afterAll(async () => {
      closeMutator?.();
      await server?.stop();
    });

    it("matches the uninstall estate ownership captures to fresh native responses", async () => {
      const native = await startApiServer();
      try {
        for (const crd of CONTROLLER_CRDS) expect((await native.create(crd)).status).toBe(201);
        const port = new KubeClient(native.clientOptions({ user: "ownership-capture", groups: ["system:masters"] }));
        await native.eventually(async () => {
          const served = await readServedApis(port);
          return served["external-secrets"] && served["load-balancer-controller"] ? true : undefined;
        });
        const objects = [
          ...new Map(
            [...chartObjects(), ...chartObjects(true)].map((object) => [chartCaptureKey(object), object]),
          ).values(),
        ].sort((left, right) => Number(right.kind === "Namespace") - Number(left.kind === "Namespace"));
        const version = repositoryPins()["kube-apiserver"];
        const writing = process.env.WD_UNINSTALL_OWNERSHIP_OUT;
        const fake = writing ? undefined : uninstallChartClient(objects, version);
        const captures: ChartCapture = {};
        const namespaces = objects.filter((object) => object.kind === "Namespace");
        const namespaceCreates = new Map<string, Awaited<ReturnType<typeof port.dryRunApply>>>();
        for (const object of namespaces)
          namespaceCreates.set(renderedObjectSha256(object), await port.dryRunApply(object, "create"));
        const namespace = structuredClone(namespaces[0]);
        if (!namespace) throw new Error("The uninstall render has no namespace.");
        delete (namespace.metadata as O).annotations;
        expect((await native.create(namespace)).status).toBe(201);
        for (const object of objects) {
          const key = chartCaptureKey(object);
          const row = { apply: [], create: [] } as ChartCapture[string];
          for (const operation of ["apply", "create"] as const) {
            const actual =
              object.kind === "Namespace" && operation === "create"
                ? namespaceCreates.get(renderedObjectSha256(object))
                : await port.dryRunApply(object, operation);
            expect(actual?.ok, [chartKey(object), operation, JSON.stringify(actual)].join(" ")).toBe(true);
            if (!actual?.ok) throw new Error("Native capture failed.");
            const stable = stableNativeResponse(actual.object);
            if (writing) row[operation] = capturedEdits(object, stable);
            else {
              const model = await fake?.dryRunApply(object, operation);
              expect(model?.ok).toBe(true);
              if (!model?.ok) throw new Error("Recorded capture is unreadable.");
              expect((model.object.metadata as O).managedFields, chartKey(object) + " " + operation).toEqual(
                (stable.metadata as O).managedFields,
              );
              if (object.kind === "Deployment")
                expect(model.object, chartKey(object) + " " + operation).toEqual(stable);
            }
          }
          captures[key] = row;
        }
        if (writing)
          writeFileSync(
            writing,
            "{\n" +
              Object.entries(captures)
                .map(([key, row]) => JSON.stringify(key) + ": " + JSON.stringify(row))
                .join(",\n") +
              "\n}\n",
          );
      } finally {
        await native.stop();
      }
    }, 120_000);

    it("applies the current writer chart on a stock cluster with no predecessor generation", async () => {
      const fresh = await startApiServer();
      try {
        await administratorManifest(fresh, render(RUNNING, true));
        const port = new KubeClient(fresh.clientOptions(GATE));
        const rendered = render(RUNNING, true);
        const options = { ...input(rendered), client: port };
        const plan = await kubeDryRun(options);
        if (!plan.ok) throw new Error(JSON.stringify(plan));
        const moved = await kubeApply({ ...options, ...plan, phase: "union" });
        expect(moved.ok, JSON.stringify(moved)).toBe(true);
        const policy = await fresh.get("admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicy", IMAGES_POLICY);
        expect(policy.body).toMatchObject({
          metadata: { annotations: { "wardensec.ai/case-notice-writer": "aaaaaaaa" } },
        });
        expect(imagesBySa(policy.body as KubeObject)?.wardensec).toEqual([RUNNING]);
        const ns = rendered.find((o) => o.kind === "Namespace") as KubeObject;
        const old = (await port.get(refOf(ns))) as KubeObject;
        const oldMeta = old.metadata as { resourceVersion: string; annotations: Record<string, string> };
        expect(await port.apply(policy.body as KubeObject)).toMatchObject({ ok: false, status: 403 });
        const closed = {
          ...ns,
          metadata: {
            ...(ns.metadata as O),
            resourceVersion: oldMeta.resourceVersion,
            annotations: { ...oldMeta.annotations, "wardensec.ai/scanner-generation": "closed" },
          },
        };
        const stale = await kubeApply({
          ...options,
          ...plan,
          phase: "narrow",
          beforeNarrow: async () => {
            expect(await port.apply(closed)).toMatchObject({ ok: true });
            return null;
          },
        });
        expect(stale.ok).toBe(false);
        expect(
          await port.apply({ ...ns, metadata: { ...(ns.metadata as O), resourceVersion: oldMeta.resourceVersion } }),
        ).toMatchObject({ ok: false, status: 409 });
        const now = await port.get(refOf(ns));
        if (!now) throw new Error("missing namespace after close");
        expect(selectedImages((policy.body as KubeObject).spec, (now.metadata as O).annotations)?.wardensec).toEqual(
          [],
        );
        const cron = await fresh.get("batch/v1", "CronJob", "wardensec", "wardensec");
        expect(cron.body).toMatchObject({
          spec: {
            jobTemplate: {
              spec: {
                template: {
                  spec: {
                    containers: [
                      {
                        env: expect.arrayContaining([{ name: "WARDEN_CASE_NOTICE_WRITER", value: RUNNING }]),
                      },
                    ],
                  },
                },
              },
            },
          },
        });
      } finally {
        await fresh.stop();
      }
    }, 120_000);

    // The delay is how many dry runs of the closed transition admission still refuses, as a cache behind the stored
    // policy does: past the old bound of ten one-second tries, and once with another policy's denial, never waited on.
    it.each([
      { delay: "two seconds", denials: 2, policy: "wardensec-namespace" },
      { delay: "fifteen seconds", denials: 15, policy: "wardensec-namespace" },
      { delay: "no wait for another policy", denials: 1, policy: "wardensec-guard" },
    ])(
      "upgrades objects created by the earlier apply-only installer without a creation receipt ($delay)",
      { timeout: 120_000 },
      async ({ denials, policy }) => {
        const fresh = await startApiServer();
        try {
          const opts = fresh.clientOptions(GATE);
          const sentOwnership: string[] = [];
          const closedVersions: string[] = [];
          const transitionWrites: string[] = [];
          const settleWaits: number[] = [];
          const namespaceRefusals: string[] = [];
          const started = Date.now();
          const port = new KubeClient({
            ...opts,
            transport(request) {
              if (request.headers["content-type"] === "application/json-patch+json") sentOwnership.push(request.path);
              if (request.method === "PATCH" && request.path === "/api/v1/namespaces/wardensec") {
                const requestBody = JSON.parse(request.body.toString("utf8")) as {
                  metadata: { resourceVersion: string; annotations: Record<string, string> };
                };
                const { annotations, resourceVersion } = requestBody.metadata;
                if (annotations["wardensec.ai/scanner-generation"] === "closed") {
                  expect(annotations["wardensec.ai/current-generation"]).toBe(H("2"));
                  expect(annotations["wardensec.ai/leaving-generation"]).toBe(H("1"));
                  if (new URLSearchParams(request.queryString).get("dryRun") === "All") {
                    closedVersions.push(resourceVersion);
                    // The API server's own Status while its admission cache is still on the old policy.
                    if (closedVersions.length <= denials) {
                      expect(transitionWrites).toEqual([]);
                      const cause = `ValidatingAdmissionPolicy '${policy}' with binding '${policy}' denied request: Select only the administrator-approved generations and console target.`;
                      return Promise.resolve({
                        status: 403,
                        headers: { "content-type": "application/json" },
                        body: Buffer.from(
                          JSON.stringify({
                            apiVersion: "v1",
                            kind: "Status",
                            metadata: {},
                            status: "Failure",
                            message: `namespaces "wardensec" is forbidden: ${cause}`,
                            reason: "Forbidden",
                            details: { name: "wardensec", kind: "namespaces", causes: [{ message: cause }] },
                            code: 403,
                          }),
                        ),
                      });
                    }
                  } else {
                    transitionWrites.push(resourceVersion);
                  }
                }
              }
              return opts.transport(request).then((answer) => {
                // A refused namespace write is kept whole, so a failure below names what the server said and when.
                if (request.path === "/api/v1/namespaces/wardensec" && answer.status >= 400)
                  namespaceRefusals.push(
                    `${Date.now() - started}ms ${request.method} ${request.queryString} ${answer.status} ${answer.body.toString("utf8")}`,
                  );
                return answer;
              });
            },
          });
          const old = render(RUNNING);
          await administratorManifest(fresh, old);
          const namespace = old.find((object) => object.kind === "Namespace");
          if (!namespace) throw new Error("missing Warden namespace");
          expect((await port.apply(namespace)).ok).toBe(true);
          const legacy = new Map<string, { object: KubeObject; uid: string }>();
          for (const object of old) {
            const ref = refOf(object);
            if (
              ref.kind === "Namespace" ||
              ADMINISTRATOR_KINDS.has(ref.kind) ||
              ref.kind === "ValidatingAdmissionPolicy"
            )
              continue;
            const made = await port.apply(object);
            expect(made.ok, `${ref.kind} ${ref.name}`).toBe(true);
            if (!made.ok) throw new Error("the earlier apply did not store its object");
            const metadata = made.object.metadata as {
              uid: string;
              managedFields: { manager: string; operation: string }[];
            };
            expect(
              metadata.managedFields.filter((row) => row.manager === "wardensec-gate").map((row) => row.operation),
            ).toEqual(["Apply"]);
            legacy.set(`${ref.kind}/${ref.name}`, { object: made.object, uid: metadata.uid });
          }
          expect(legacy.size).toBeGreaterThan(10);
          const consolePath = "/apis/apps/v1/namespaces/wardensec/deployments/wardensec-console";
          expect(
            (
              await fresh.request(
                "PATCH",
                consolePath + "/status?fieldManager=deployment-controller",
                { status: { replicas: 1, readyReplicas: 1 } },
                { patchType: "merge-patch+json" },
              )
            ).status,
          ).toBe(200);
          const consoleRef = refOf(legacy.get("Deployment/wardensec-console")?.object as KubeObject);
          const observed = await port.get(consoleRef);
          expect((observed?.metadata as O | undefined)?.managedFields).toEqual(
            expect.arrayContaining([
              expect.objectContaining({ manager: "wardensec-gate", operation: "Apply" }),
              expect.objectContaining({ manager: "deployment-controller", operation: "Update", subresource: "status" }),
            ]),
          );
          const rendered = render(TARGET);
          await administratorManifest(fresh, rendered, { image: RUNNING, sha256: H("1") });
          const upgrade = {
            ...input(rendered),
            client: port,
            previousRelease: H("1"),
            predecessorRef: RUNNING,
            scannerWorkloads: () => port.rolloutObjects("wardensec"),
            sleep: (ms: number) => {
              settleWaits.push(ms);
              return new Promise<void>((resolve) => setTimeout(resolve, ms));
            },
          };
          const reviewed = await kubeDryRun(upgrade);
          expect(reviewed.ok, JSON.stringify([reviewed.ok ? [] : reviewed.refusals, namespaceRefusals])).toBe(true);
          let existing = 0;
          for (const row of reviewed.plan.objects) {
            if (!legacy.has(`${row.kind}/${row.name}`)) continue;
            existing++;
            expect(["modify", "unchanged"]).toContain(row.action);
            expect(row.creation_fields_sha256).toBeUndefined();
          }
          expect(existing).toBeGreaterThan(10);
          const result = await kubeApply({ ...upgrade, ...reviewed, phase: "union" });
          if (policy !== "wardensec-namespace") {
            expect(result).toMatchObject({
              ok: false,
              applied: [],
              refusals: [
                { code: "GATE_KUBE_REFUSED", detail: "the dry run of Namespace wardensec: refused (403 Forbidden)" },
              ],
            });
            expect(closedVersions).toHaveLength(1);
            expect(transitionWrites).toEqual([]);
            return;
          }
          expect(result.ok, JSON.stringify([result, namespaceRefusals])).toBe(true);
          expect(settleWaits.slice(0, denials)).toEqual(Array.from({ length: denials }, () => 1000));
          expect(closedVersions).toHaveLength(denials + 1);
          expect(new Set(closedVersions).size).toBe(1);
          expect(transitionWrites).toEqual([closedVersions[0]]);
          const births = result.births ?? [];
          expect(births.every((birth) => !legacy.has(`${birth.kind}/${birth.name}`))).toBe(true);
          if (births.length)
            expect(await ownCreatedObjects(port, reviewed.plan, rendered, births, () => undefined)).toBeNull();
          expect(sentOwnership).not.toContain(consolePath);
          expect((await port.get(consoleRef))?.metadata).toMatchObject({
            uid: legacy.get("Deployment/wardensec-console")?.uid,
          });
          expect(JSON.stringify((await port.get(consoleRef))?.spec)).toContain(TARGET);
        } finally {
          await fresh.stop();
        }
      },
    );

    it("plans and applies a fresh install in order, with JSON bodies, the gate's manager and no force", async () => {
      const rendered = render(RUNNING);
      const p = await planned(rendered);
      expect(p.plan.objects[0]).toMatchObject({ kind: "Namespace", action: "modify" });
      const r = await apply(rendered, p, "union");
      expect(r.ok, JSON.stringify(r).slice(0, 4000)).toBe(true);
      expect(r.applied).toHaveLength(p.plan.objects.filter((o) => o.action !== "unchanged").length);
      for (const o of rendered) {
        const meta = o.metadata as { name: string; namespace?: string };
        const got = await server.get(String(o.apiVersion), String(o.kind), meta.name, meta.namespace);
        expect(got.status, `${o.kind} ${meta.name}`).toBe(200);
      }
      const posts = sent.filter((s) => s.method === "POST" && !s.query.startsWith("dryRun"));
      expect(posts).toHaveLength(r.applied.filter((row) => row.action === "create").length);
      for (const s of posts) {
        expect(s.contentType).toBe("application/json");
        expect(s.query).toBe("fieldManager=wardensec-gate");
      }
      const ownership = sent.filter((s) => s.contentType === "application/json-patch+json");
      expect(ownership).toHaveLength(posts.length);
      for (const s of ownership) {
        expect((JSON.parse(s.body) as { op: string; path: string }[]).map(({ op, path }) => [op, path])).toEqual([
          ["test", "/metadata/uid"],
          ["test", "/metadata/resourceVersion"],
          ["replace", "/metadata/managedFields"],
        ]);
      }
      const patches = sent.filter((s) => s.contentType === "application/apply-patch+yaml");
      expect(patches.length).toBeGreaterThan(0);
      for (const s of patches) {
        expect(s.contentType).toBe("application/apply-patch+yaml");
        expect(s.query).toMatch(/^(dryRun=All&)?fieldManager=wardensec-gate&force=false$/);
        expect(() => JSON.parse(s.body)).not.toThrow();
      }
      expect(patches.filter((s) => !s.query.startsWith("dryRun"))).toHaveLength(
        r.applied.filter((row) => row.action === "modify").length,
      );
      expect(await liveImages()).toEqual({
        wardensec: [RUNNING],
        "wardensec-console": [RUNNING],
        "wardensec-egress": [RUNNING],
      });
    });

    it("re-runs UNCHANGED on the chart's own RBAC once the bootstrap access is gone", async () => {
      // The gate uses its own grants from its first call.
      await server.eventually(async () =>
        (await server.can(GATE, { verb: "list", resource: "secrets", namespace: "wardensec" })) ? undefined : true,
      );
      const rendered = render(RUNNING);
      const p = await planned(rendered);
      expect(p.plan.objects.filter((o) => o.action !== "unchanged").map((o) => `${o.kind}/${o.name}`)).toEqual([]);
      const before = sent.length;
      expect(await apply(rendered, p, "union")).toMatchObject({ ok: true, applied: [] });
      expect(sent.slice(before).filter((s) => s.method === "PATCH" && !s.query.startsWith("dryRun"))).toEqual([]);
    });

    it("hands off a new Deployment and ServiceAccount after controller writes", async () => {
      const namespace = "ownership-proof";
      expect((await server.create({ apiVersion: "v1", kind: "Namespace", metadata: { name: namespace } })).status).toBe(
        201,
      );
      const owner = new KubeClient(server.clientOptions({ user: "ownership-test", groups: ["system:masters"] }));
      const account = {
        apiVersion: "v1",
        kind: "ServiceAccount",
        metadata: { namespace, name: "born-account" },
        automountServiceAccountToken: false,
      };
      const deployment = {
        apiVersion: "apps/v1",
        kind: "Deployment",
        metadata: { namespace, name: "born-deployment" },
        spec: {
          replicas: 1,
          selector: { matchLabels: { app: "born" } },
          template: { metadata: { labels: { app: "born" } }, spec: { containers: [{ name: "app", image: RUNNING }] } },
        },
      };
      const created = [];
      for (const object of [deployment, account]) created.push(await createReviewed(owner, object));
      // The head has checkpointed both POST responses. Neither identity is inferred from the object's current name.
      const journal = JSON.parse(JSON.stringify(created)) as typeof created;
      const proposal = await kubeDryRun({ ...input([]), client: owner });
      const chartPlan = {
        ...proposal.plan,
        objects: [deployment, account].map((object, order) => ({
          ...refOf(object),
          order,
          action: "create" as const,
          changed_paths: [],
          undeclared: [],
          rendered_sha256: renderedObjectSha256(object),
          dry_run_sha256: null,
        })),
      };
      const depPath = `/apis/apps/v1/namespaces/${namespace}/deployments/${deployment.metadata.name}`;
      const accountPath = `/api/v1/namespaces/${namespace}/serviceaccounts/${account.metadata.name}`;
      expect(
        (
          await server.request(
            "PATCH",
            `${depPath}/status?fieldManager=deployment-controller`,
            { status: { replicas: 2, readyReplicas: 1 } },
            { patchType: "merge-patch+json" },
          )
        ).status,
      ).toBe(200);
      expect(
        (
          await server.request(
            "PATCH",
            `${accountPath}?fieldManager=token-controller`,
            { secrets: [{ name: "controller-token" }] },
            { patchType: "merge-patch+json" },
          )
        ).status,
      ).toBe(200);
      const foreignEntries = async (object: KubeObject) => {
        const live = await owner.get(refOf(object));
        if (!live) throw new Error("missing object after create");
        return (live.metadata as { managedFields: { manager: string; time?: string }[] }).managedFields
          .filter(({ manager }) => manager !== "wardensec-gate")
          .map(({ time: _time, ...entry }) => entry);
      };
      const oldForeign = await Promise.all([foreignEntries(deployment), foreignEntries(account)]);
      expect(oldForeign.flatMap((entry) => entry.map(({ manager }) => manager))).toEqual(
        expect.arrayContaining(["deployment-controller", "token-controller"]),
      );
      const handoff = owner.handoff.bind(owner);
      let raced = false;
      owner.handoff = async (...args) => {
        if (!raced) {
          raced = true;
          expect(
            (
              await server.request(
                "PATCH",
                `${depPath}/status?fieldManager=deployment-controller`,
                { status: { replicas: 2, readyReplicas: 2 } },
                { patchType: "merge-patch+json" },
              )
            ).status,
          ).toBe(200);
        }
        return handoff(...args);
      };
      const log: unknown[] = [];
      expect(
        await ownCreatedObjects(owner, chartPlan, [deployment, account], journal, (line) => log.push(line)),
      ).toBeNull();
      expect(log).toEqual([
        { object: refOf(deployment), attempt: 2, outcome: "finished" },
        { object: refOf(account), attempt: 1, outcome: "finished" },
      ]);
      expect(await Promise.all([foreignEntries(deployment), foreignEntries(account)])).toEqual(oldForeign);
      expect((await owner.get(refOf(deployment)))?.status).toMatchObject({ readyReplicas: 2 });
      expect((await owner.get(refOf(account)))?.secrets).toEqual([{ name: "controller-token" }]);
      expect((await owner.dryRunApply(deployment)).ok).toBe(true);
      expect((await owner.dryRunApply(account)).ok).toBe(true);

      expect((await server.request("DELETE", accountPath)).status).toBe(200);
      expect((await owner.create(account)).ok).toBe(true);
      const replacement = await owner.get(refOf(account));
      const recorded = journal.find(({ kind }) => kind === "ServiceAccount");
      if (!replacement || !recorded) throw new Error("missing account or recorded UID");
      expect(await ownCreatedObjects(owner, chartPlan, [deployment, account], journal, () => undefined)).toContain(
        `has observed UID ${(replacement.metadata as { uid: string }).uid}. Expected UID ${recorded.uid}.`,
      );
    }, 30_000);

    it.each([
      "extra environment entry",
      "reordered environment",
      "extra manager path",
      "extra POST path",
      "changed default value",
      "unrendered apply path",
    ] as const)(
      "refuses %s outside the proved creation ownership",
      async (mutation) => {
        const namespace = "ownership-proof";
        const owner = new KubeClient(server.clientOptions({ user: "ownership-test", groups: ["system:masters"] }));
        const name = mutation.replaceAll(" ", "-").toLowerCase();
        const env = [
          { name: "FIRST", value: "1" },
          { name: "SECOND", value: "2" },
        ];
        const container = { name: "probe", image: RUNNING, env };
        const object = {
          apiVersion: "apps/v1",
          kind: "Deployment",
          metadata: { name, namespace },
          spec: {
            selector: { matchLabels: { app: name } },
            template: { metadata: { labels: { app: name } }, spec: { containers: [container] } },
          },
        };
        if (mutation === "extra POST path" || mutation === "unrendered apply path") {
          const ssa = await owner.dryRunApply(object);
          const post = await owner.dryRunApply(object, "create");
          if (!ssa.ok || !post.ok) throw new Error("native ownership probes did not complete");
          const expected = creationFields(object, ssa.object, post.object);
          if (!expected) throw new Error("native ownership proof did not resolve");
          const manager = (
            (mutation === "extra POST path" ? post.object : ssa.object).metadata as {
              managedFields: Array<{ manager: string; fieldsV1: O }>;
            }
          ).managedFields.find((entry) => entry.manager === "wardensec-gate");
          if (!manager) throw new Error("POST probe manager missing");
          manager.fieldsV1["f:unexpected"] = {};
          expect(creationFields(object, ssa.object, post.object)).toBeNull();
          if (mutation === "unrendered apply path") return;
        }
        const birth = await createReviewed(owner, object);
        const ref = refOf(object);
        const blankPlan = (await kubeDryRun({ ...input([]), client: owner, namespace })).plan;
        const approved = {
          ...blankPlan,
          objects: [
            {
              ...ref,
              order: 0,
              action: "create" as const,
              changed_paths: [],
              undeclared: [],
              rendered_sha256: renderedObjectSha256(object),
              dry_run_sha256: null,
              creation_fields_sha256: creationFieldsDigest(birth.fields),
            },
          ],
        };
        const path = `/apis/apps/v1/namespaces/${namespace}/deployments/${name}`;
        const live = await owner.get(ref);
        if (!live) throw new Error("the created test object is missing");
        const metadata = live.metadata as { managedFields: Array<{ manager: string; fieldsV1?: O }> };
        const entry = metadata.managedFields.find(({ manager }) => manager === "wardensec-gate");
        if (!entry?.fieldsV1) throw new Error("the POST manager entry is missing");
        const handoff = owner.handoff.bind(owner);
        let writes = 0;
        owner.handoff = (...args) => {
          writes++;
          return handoff(...args);
        };

        if (mutation === "extra POST path") {
          entry.fieldsV1["f:unexpected"] = {};
          expect(birthOf(ref, live, birth.fields)).toBeNull();
          return;
        }
        if (mutation === "changed default value") {
          expect((live.spec as O).progressDeadlineSeconds).toBe(600);
          expect(
            (
              await server.request(
                "PATCH",
                path + "?fieldManager=wardensec-gate",
                { spec: { progressDeadlineSeconds: 601 } },
                { patchType: "merge-patch+json" },
              )
            ).status,
          ).toBe(200);
        } else if (mutation === "extra manager path") {
          entry.fieldsV1["f:unexpected"] = {};
          expect(
            (
              await server.request(
                "PATCH",
                path,
                {
                  metadata: { managedFields: metadata.managedFields },
                },
                { patchType: "merge-patch+json" },
              )
            ).status,
          ).toBe(200);
        } else {
          const changed =
            mutation === "reordered environment" ? [...env].reverse() : [...env, { name: "EXTRA", value: "3" }];
          expect(
            (
              await server.request(
                "PATCH",
                `${path}?fieldManager=foreign-manager`,
                {
                  spec: { template: { spec: { containers: [{ ...container, env: changed }] } } },
                },
                { patchType: "merge-patch+json" },
              )
            ).status,
          ).toBe(200);
        }
        const result = await ownCreatedObjects(owner, approved, [object], [birth], () => undefined);
        expect(result).toContain(`Deployment ${namespace}/${name} (fingerprint `);
        expect(result).toContain(
          mutation === "extra manager path"
            ? "ownership differs"
            : mutation === "changed default value"
              ? "field spec.progressDeadlineSeconds differs from the recorded create"
              : "fields differ",
        );
        expect(writes).toBe(0);
      },
      30_000,
    );

    it("offers an unjournaled creation for adoption bound to its UID and hands over only that object", async () => {
      const namespace = "orphan-proof";
      expect((await server.create({ apiVersion: "v1", kind: "Namespace", metadata: { name: namespace } })).status).toBe(
        201,
      );
      const owner = new KubeClient(server.clientOptions({ user: "ownership-test", groups: ["system:masters"] }));
      const desired = render(RUNNING).find((object) => object.kind === "Deployment");
      if (!desired) throw new Error("no Deployment to create");
      (desired.metadata as O).namespace = namespace;
      const ref = refOf(desired);
      const birth = await createReviewed(owner, desired);
      const versionOf = async () => ((await owner.get(ref))?.metadata as O | undefined)?.resourceVersion;
      const born = await versionOf();
      const propose = () => kubeDryRun({ ...input([desired]), namespace, client: owner });
      const offered = await propose();
      if (!offered.ok) throw new Error(JSON.stringify(offered.refusals));
      const row = offered.plan.objects[0];
      expect(row).toMatchObject({ kind: "Deployment", name: ref.name, action: "adopt", live_uid: birth.uid });
      // The forced dry run stores nothing: the object keeps its creation entry and its version.
      const live = await owner.get(ref);
      if (!live) throw new Error("the newborn is gone");
      expect((live.metadata as O).resourceVersion).toBe(born);
      expect(unfinishedCreateUid(ref, desired, live)).toBe(birth.uid);
      const proof = await adoptionProof(owner, ref, desired, live);
      expect(proof?.fields).toBe(row?.creation_fields_sha256);
      const adopted = proof && birthOf(ref, live, proof.proof);
      if (!adopted) throw new Error("the adoption proof did not hold on the API server");
      const other = { ...adopted, uid: "11111111-1111-4111-8111-111111111111" };
      expect(await ownCreatedObjects(owner, offered.plan, [desired], [other], () => undefined)).toContain(
        "is not an approved creation",
      );
      expect(await ownCreatedObjects(owner, offered.plan, [desired], [adopted], () => undefined)).toBeNull();
      expect(((await owner.get(ref))?.metadata as O | undefined)?.uid).toBe(birth.uid);
      expect((await propose()).plan.objects[0]).toMatchObject({ action: "unchanged" });
    }, 30_000);

    it("recovers an unjournaled ConfigMap named by its content only through the printed UID-conditional delete", async () => {
      const namespace = "orphan-config";
      expect((await server.create({ apiVersion: "v1", kind: "Namespace", metadata: { name: namespace } })).status).toBe(
        201,
      );
      const owner = new KubeClient(server.clientOptions({ user: "ownership-test", groups: ["system:masters"] }));
      const desired = render(RUNNING).find(
        (object) => object.kind === "ConfigMap" && CONTENT_ADDRESSED_CONFIG.test(refOf(object).name),
      );
      if (!desired) throw new Error("no content-addressed ConfigMap to create");
      (desired.metadata as O).namespace = namespace;
      const ref = refOf(desired);
      const birth = await createReviewed(owner, desired);
      const propose = () => kubeDryRun({ ...input([desired]), namespace, client: owner });
      const refused = await propose();
      expect(refused.ok).toBe(false);
      if (refused.ok) throw new Error("the unjournaled ConfigMap passed the replan");
      const detail = refused.refusals[0]?.detail ?? "";
      expect(detail).toContain(`(UID ${birth.uid})`);
      expect(detail).toContain("stopped before recording");
      const command = /printf '%s\\n' '([^']+)' \| kubectl delete --raw '([^']+)' -f -/.exec(detail);
      const payload = command?.[1],
        path = command?.[2];
      if (!payload || !path) throw new Error("the printed UID-conditional command is missing");
      const deletion = JSON.parse(payload) as { preconditions: { uid: string } };
      expect(deletion.preconditions.uid).toBe(birth.uid);
      expect(
        (
          await server.request("DELETE", path, {
            ...deletion,
            preconditions: { uid: "11111111-1111-4111-8111-111111111111" },
          })
        ).status,
      ).toBe(409);
      expect((await server.request("DELETE", path, deletion)).status).toBe(200);
      expect(await owner.get(ref)).toBeNull();
      const reviewed = await propose();
      expect(reviewed.ok).toBe(true);
      expect(reviewed.plan.objects[0]).toMatchObject({ kind: "ConfigMap", name: ref.name, action: "create" });
    }, 30_000);

    it("leaves an object that is NOT OURS untouched", async () => {
      const other = {
        apiVersion: "v1",
        kind: "ConfigMap",
        metadata: { name: "someone-else", namespace: "wardensec" },
        data: { a: "b" },
      };
      expect((await server.create(other, { as: GATE })).status).toBe(201);
      const rv = async () =>
        (
          (await server.get("v1", "ConfigMap", "someone-else", "wardensec")).body as {
            metadata: { resourceVersion: string };
          }
        ).metadata.resourceVersion;
      const was = await rv();
      const rendered = render(RUNNING);
      const p = await planned(rendered);
      expect(p.plan.not_ours).toContainEqual({ kind: "ConfigMap", name: "someone-else" });
      expect((await apply(rendered, p, "union")).ok).toBe(true);
      expect(await rv()).toBe(was);
      expect(sent.some((s) => s.body.includes("someone-else"))).toBe(false);
    });

    it("rolls to a new release: union of running and target, then narrow to the target", async () => {
      const rendered = render(TARGET);
      previous = { sha256: generation(RUNNING), image: RUNNING };
      await administratorManifest(server, rendered, previous);
      const p = await planned(rendered);
      const u = await apply(rendered, p, "union", RUNNING);
      expect(u.ok, JSON.stringify(u).slice(0, 4000)).toBe(true);
      expect(await liveImages()).toEqual({
        wardensec: [TARGET],
        "wardensec-console": [TARGET, RUNNING],
        "wardensec-egress": [TARGET, RUNNING],
      });
      const n = await apply(rendered, p, "narrow", RUNNING);
      expect(n).toMatchObject({
        ok: true,
        applied: [{ kind: "Namespace", name: "wardensec", action: "modify" }],
      });
      expect(await liveImages()).toEqual({
        wardensec: [TARGET],
        "wardensec-console": [TARGET],
        "wardensec-egress": [TARGET],
      });
      const again = await planned(rendered);
      expect(again.plan.objects.filter((o) => o.action !== "unchanged").map((o) => `${o.kind}/${o.name}`)).toEqual([]);
    });

    it("fences predecessor Job creation and drains both writer directions under the installed RBAC", async () => {
      const scanner: Identity = {
        user: "system:serviceaccount:wardensec:wardensec",
        groups: ["system:serviceaccounts", "system:serviceaccounts:wardensec", "system:authenticated"],
      };
      for (const resource of ["validatingadmissionpolicies", "validatingadmissionpolicybindings"]) {
        const read = { verb: "get", group: "admissionregistration.k8s.io", resource, name: "wardensec-images" };
        expect(await server.can(scanner, read)).toBe(true);
        expect(await server.can(scanner, { ...read, verb: "patch" })).toBe(false);
      }
      for (const [group, resource] of [
        ["batch", "cronjobs"],
        ["batch", "jobs"],
        ["apps", "replicasets"],
        ["", "pods"],
      ] as const) {
        expect(await server.can(scanner, { verb: "list", group, resource, namespace: "wardensec" })).toBe(true);
      }
      expect(
        await server.can(scanner, {
          verb: "get",
          group: "apps",
          resource: "deployments",
          name: "wardensec-lane",
          namespace: "wardensec",
        }),
      ).toBe(true);
      expect(
        await server.can(scanner, {
          verb: "get",
          resource: "secrets",
          name: "wardensec-secrets",
          namespace: "wardensec",
        }),
      ).toBe(false);
      expect(
        await server.can(scanner, { verb: "create", group: "batch", resource: "jobs", namespace: "wardensec" }),
      ).toBe(false);
      const runJob = async (name: string) => {
        const cron = (await server.get("batch/v1", "CronJob", "wardensec", "wardensec")).body as {
          metadata: { uid: string };
          spec: { jobTemplate: { spec: O } };
        };
        return {
          apiVersion: "batch/v1",
          kind: "Job",
          metadata: {
            name,
            namespace: "wardensec",
            ownerReferences: [
              {
                apiVersion: "batch/v1",
                kind: "CronJob",
                name: "wardensec",
                uid: cron.metadata.uid,
                controller: true,
              },
            ],
          },
          spec: cron.spec.jobTemplate.spec,
        };
      };
      // The normal head stages the rollout reads on a stock predecessor before it asks the hands to move.
      if (TAGGED_CHART !== null) {
        const role = render(TARGET).find((o) => o.kind === "Role" && (o.metadata as O).name === "gate");
        if (role === undefined) throw new Error("the gate Role was not rendered");
        expect(await client.apply(rolloutRole(role))).toMatchObject({ ok: false, status: 403 });
        await server.eventually(async () => {
          try {
            await client.rolloutObjects("wardensec");
            return true;
          } catch {
            return undefined;
          }
        });
      }
      for (const [direction, chart, image] of [
        ["forward", render(RUNNING, true), RUNNING],
        ["reverse", render(TARGET).map(rolloutRole), TARGET],
      ] as const) {
        const active = await runJob(`writer-${direction}`);
        const created = await server.create(active);
        expect(created.status, JSON.stringify(created.body)).toBe(201);
        const jobUid = (created.body as { metadata: { uid: string } }).metadata.uid;
        const podName = `writer-pod-${direction}`;
        const pod = {
          apiVersion: "v1",
          kind: "Pod",
          metadata: {
            name: podName,
            namespace: "wardensec",
            ownerReferences: [
              {
                apiVersion: "batch/v1",
                kind: "Job",
                name: active.metadata.name,
                uid: jobUid,
                controller: true,
              },
            ],
          },
          spec: (active.spec.template as O).spec,
        };
        const predecessor = direction === "forward" ? TARGET : RUNNING;
        previous = { sha256: generation(predecessor), image: predecessor };
        await administratorManifest(server, chart, previous);
        const pending = await apply(chart, await planned(chart), "union", predecessor);
        expect(pending, JSON.stringify(pending)).toMatchObject({
          ok: false,
          refusals: [{ code: "GATE_KUBE_ROLLOUT_PENDING" }],
        });
        expect((await liveImages())?.wardensec).toEqual([]);
        const late = { ...active, metadata: { ...active.metadata, name: `late-${direction}` } };
        const rejected = await server.create(late);
        expect(rejected.status, JSON.stringify(rejected.body)).toBe(403);
        expect(JSON.stringify(rejected.body)).toContain("wardensec-images");
        const rejectedPod = await server.create(pod);
        expect([403, 422], JSON.stringify(rejectedPod.body)).toContain(rejectedPod.status);
        expect(JSON.stringify(rejectedPod.body)).toMatch(/ValidatingAdmissionPolicy 'wardensec-(images|guard)'/);
        const jobPath = `/apis/batch/v1/namespaces/wardensec/jobs/${active.metadata.name}`;
        const deletion = { propagationPolicy: "Background", gracePeriodSeconds: 0 };
        expect((await server.request("DELETE", jobPath, deletion)).status).toBe(200);
        expect((await server.request("GET", jobPath)).status).toBe(404);
        const plan = await planned(chart);
        const moved = await apply(chart, plan, "union", predecessor);
        expect(moved.ok, JSON.stringify(moved)).toBe(true);
        expect(moved.progress.acknowledged).toBe(moved.applied.length);
        expect((await liveImages())?.wardensec).toEqual([image]);
        const postSwitch = await server.create(late);
        expect(postSwitch.status).toBe(403);
        const narrow = await apply(chart, plan, "narrow", predecessor);
        expect(narrow.ok, JSON.stringify(narrow)).toBe(true);
      }
    }, 120_000);
    it("the hands re-derive from gate/: a foreign render pointer and a replayed plan are refused, nothing written", async () => {
      const enc = (v: unknown) => new Uint8Array(Buffer.from(JSON.stringify(v)));
      const bucket = new Bucket();
      const rel = release();
      stock(bucket, rel, [indexText({ serial: 1, releases: [rel] })]);
      const verified = await verifyStocked(bucket, rel.sha, BUILT_IN, true);
      if (!verified.ok) throw new Error(verified.detail);
      // the hands run only images from the gate stack's pull-through cache.
      const cache = cacheRepositoryOf(ARN) as string;
      const ref = `${cache}@${verified.release.text.image.index}`;
      const pem = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ0E=\n-----END CERTIFICATE-----\n";
      bucket.objects.set(
        CLUSTER_KEY,
        enc({ v: 1, cluster_arn: ARN, endpoint: "https://envtest.invalid", certificate_authority: btoa(pem) }),
      );
      const hands = createHands({
        clusterArn: ARN,
        imageRepository: cache,
        store: bucket,
        builtInRoot: BUILT_IN,
        allowTestRoots: true,
        kube: () => client,
      });
      const putRender = (values_sha256: string) => {
        const r: GateRender = {
          v: 1,
          cluster_arn: ARN,
          namespace: "wardensec",
          delivery: "setup",
          release_sha256: rel.sha,
          values_sha256,
          keeper_values: [],
          objects: render(ref, false, rel.sha),
        };
        const bytes = enc(r);
        const sha = hex(bytes);
        bucket.objects.set(renderKey(sha), bytes);
        return sha;
      };
      previous = undefined;
      const manifests = render(ref, false, rel.sha);
      await administratorManifest(server, manifests);
      // Simulate the prior scanner version closed and selected by its already approved namespace transition.
      const ns = manifests.find((o) => o.kind === "Namespace") as KubeObject;
      const current = await client.get(refOf(ns));
      if (!current) throw new Error("missing namespace");
      expect(
        await client.apply({
          ...ns,
          metadata: { ...(ns.metadata as O), resourceVersion: (current.metadata as O).resourceVersion },
        }),
      ).toMatchObject({ ok: true });
      const schedule = manifests.find((o) => o.kind === "CronJob") as KubeObject;
      await server.eventually(async () => ((await client.dryRunApply(schedule)).ok ? true : undefined));
      const ours = putRender(H("b"));
      const other = putRender(H("c"));
      const writesSent = () => sent.filter((x) => x.method === "PATCH" && !x.query.startsWith("dryRun")).length;

      const d = (await hands({ op: "dryrun", render_sha256: ours })) as {
        ok: boolean;
        kube_plan_sha256: string;
        plan: unknown;
      };
      expect(d.ok, JSON.stringify((d as unknown as { refusals: unknown }).refusals)).toBe(true);
      const name = d.kube_plan_sha256;
      const before = writesSent();
      bucket.objects.set(kubePlanKey(name), enc({ v: 1, render_sha256: other, plan: d.plan }));
      expect(await hands({ op: "apply", kube_plan_sha256: name, phase: "union" })).toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_KUBE_PLAN_FOREIGN" }],
      });
      expect(writesSent()).toBe(before);

      bucket.objects.set(kubePlanKey(name), enc({ v: 1, render_sha256: ours, plan: d.plan }));
      const u = await hands({ op: "apply", kube_plan_sha256: name, phase: "union" });
      expect(u, JSON.stringify(u).slice(0, 4000)).toMatchObject({ ok: true, phase: "union" });
      expect((await liveImages())?.wardensec).toEqual([ref]);

      const after = writesSent();
      expect(await hands({ op: "apply", kube_plan_sha256: name, phase: "union" })).toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_KUBE_PLAN_FOREIGN" }],
      });
      expect(writesSent()).toBe(after);

      const adm = (await hands({ op: "read", what: "admission" })) as { ok: boolean; objects: { present: boolean }[] };
      expect(adm.ok).toBe(true);
      expect(adm.objects.every((o) => o.present)).toBe(true);
      expect(writesSent()).toBe(after);
    });

    // the same server, which serves no CRDs, is a cluster without the External Secrets Operator or the AWS Load
    // Balancer Controller. Discovery says so, and the plan of the whole render names both, never GATE_KUBE_REFUSED.
    it("names the missing cluster prerequisites from discovery and from the plan of the whole render", async () => {
      expect(await readServedApis(client)).toEqual({ "external-secrets": false, "load-balancer-controller": false });
      const ns = await client.get({ kind: "Namespace", apiVersion: "v1", name: "wardensec", namespace: null });
      const selected =
        ns && ((ns.metadata as O).annotations as Record<string, string>)["wardensec.ai/current-generation"];
      const running = (await liveImages())?.wardensec?.[0];
      if (!selected || !running) throw new Error("missing installed generation");
      const whole = renderWhole(running, selected);
      await administratorManifest(server, whole);
      for (const k of CRD_KINDS) expect(whole.map((o) => String(o.kind))).toContain(k);
      const r = await kubeDryRun(input(whole));
      expect(r.ok).toBe(false);
      if (r.ok) return;
      expect(r.refusals.map((x) => x.code)).not.toContain("GATE_KUBE_REFUSED");
      // Each unserved object is named once, after its controller's fixed sentence; both controllers are named.
      const unserved = whole.filter((o) =>
        ["SecretStore", "ExternalSecret", "TargetGroupBinding"].includes(String(o.kind)),
      );
      expect(r.refusals.map((x) => x.detail).sort()).toEqual(
        unserved
          .map(
            (o) =>
              `${o.kind === "TargetGroupBinding" ? LOAD_BALANCER_CONTROLLER.sentence : EXTERNAL_SECRETS.sentence} Object ${ownershipObjectName(refOf(o))}.`,
          )
          .sort(),
      );
      expect(new Set(r.refusals.map((x) => x.detail.slice(0, x.detail.indexOf(" Object "))))).toEqual(
        new Set([EXTERNAL_SECRETS.sentence, LOAD_BALANCER_CONTROLLER.sentence]),
      );
    });

    // From here the server serves the three controller kinds and runs nothing that acts on them: the CRDs left behind by
    // an uninstalled controller, or a controller running whose reconcile never reaches Warden's objects.
    const measure = (objects: readonly KubeObject[]) =>
      measureControllers(
        {
          get: (ref) => client.get(ref),
          now: () => Date.now(),
          sleep: (ms) => new Promise<void>((r) => setTimeout(r, ms)),
        },
        controllerRefs(objects),
        { waitMs: 2_000, pollMs: 500 },
      );

    it("measures nothing applied yet once the CRDs are served, before the controllers' objects exist", async () => {
      for (const c of CONTROLLER_CRDS)
        expect((await server.create(c)).status, (c.metadata as { name: string }).name).toBe(201);
      const mutator = await lbcMutator(server.servingPair());
      closeMutator = mutator.close;
      expect((await server.create(mutator.config)).status).toBe(201);
      await server.eventually(async () => {
        const s = await readServedApis(client);
        return s["external-secrets"] && s["load-balancer-controller"] ? true : undefined;
      });
      const whole = renderWhole(RUNNING);
      const refs = controllerRefs(whole);
      expect(new Set(refs.map((r) => r.kind))).toEqual(
        new Set(["SecretStore", "ExternalSecret", "TargetGroupBinding"]),
      );
      for (const r of refs) expect(await client.get(r), `${r.kind} ${r.name}`).toBeNull();
      const m = await measure(whole);
      expect(m.eso).toEqual({
        state: "absent",
        object: expect.stringMatching(/^(SecretStore|ExternalSecret) /),
        reason: null,
      });
      expect(m.lbc).toEqual({ state: "absent", object: "TargetGroupBinding wardensec-console", reason: null });
      expect(controllerRefusals(m)).toEqual([]);
      expect(summaryOf(m)).toBe("absent");
    });

    it("applies the SecretStore, ExternalSecrets and TargetGroupBinding, and with no controller names both no-reconcile codes", async () => {
      // The workloads keep the image they run: only the controllers' objects and the console's edge are new.
      const running = (await liveImages())?.wardensec?.[0];
      expect(running).toBeDefined();
      const entered = (await client.get({
        kind: "Namespace",
        apiVersion: "v1",
        name: "wardensec",
        namespace: null,
      })) as KubeObject;
      const whole = renderWhole(
        running as string,
        ((entered.metadata as O).annotations as Record<string, string>)["wardensec.ai/current-generation"],
      );
      // The guard admits the console's TargetGroupBinding only for the target group its live values name, so those
      // values go live first, and the whole render is planned once the API server enforces them.
      previous = undefined;
      await administratorManifest(server, whole);
      const edge = whole.filter((o) => !CRD_KINDS.has(String(o.kind)));
      const e = await apply(edge, await planned(edge), "union");
      expect(e.ok, JSON.stringify(e).slice(0, 4000)).toBe(true);
      const tgb = whole.find((o) => o.kind === "TargetGroupBinding") as KubeObject;
      await server.eventually(async () =>
        (await server.create(tgb, { as: GATE, dryRun: true })).status === 201 ? true : undefined,
      );
      const p = await planned(whole);
      const fresh = p.plan.objects.filter((o) => o.action === "create").map((o) => o.kind);
      for (const k of CRD_KINDS) expect(fresh).toContain(k);
      const r = await apply(whole, p, "union");
      expect(r.ok, JSON.stringify(r).slice(0, 4000)).toBe(true);
      // Applied as the gate on the chart's own RBAC (the bootstrap access is gone), and still without a status.
      const refs = controllerRefs(whole);
      for (const ref of refs) {
        const live = await client.get(ref);
        expect(live, `${ref.kind} ${ref.name}`).not.toBeNull();
        expect((live as O).status, `${ref.kind} ${ref.name}`).toBeUndefined();
      }
      const bound = await server.get("elbv2.k8s.aws/v1beta1", "TargetGroupBinding", "wardensec-console", "wardensec");
      expect((bound.body as { spec: O }).spec).toMatchObject(CONSOLE_TG_FACTS);
      const again = await planned(whole);
      const moved = again.plan.objects.filter((o) => CRD_KINDS.has(o.kind) && o.action !== "unchanged");
      expect(moved.map((o) => `${o.kind}/${o.name}`)).toEqual([]);
      const m = await measure(whole);
      expect(m.waited_s).toBeGreaterThanOrEqual(2);
      expect(m.eso.state).toBe("not_reconciling");
      expect(m.eso.object).toMatch(/^(SecretStore|ExternalSecret) wardensec-/);
      expect(m.lbc).toEqual({
        state: "not_reconciling",
        object: "TargetGroupBinding wardensec-console",
        reason: null,
      });
      expect(controllerRefusals(m)).toEqual([
        {
          code: "GATE_KUBE_ESO_NOT_RECONCILING",
          detail: esoNotReconcilingSentence(m.eso.object as string, m.waited_s),
        },
        {
          code: "GATE_KUBE_LBC_NOT_RECONCILING",
          detail: lbcNotReconcilingSentence("TargetGroupBinding wardensec-console", m.waited_s),
        },
      ]);
    });
  },
);
