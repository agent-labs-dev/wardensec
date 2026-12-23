import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../chart/render.js";
import { listOutgoingGeneration } from "../install/kube/admission-generations.js";
import { type ApiServer, envtestPlan, type KubeResponse, startApiServer } from "../testing/apiserver.js";

// The images policy, rendered from the chart and applied alone to the pinned local
// API server (src/testing/apiserver.ts), refuses every container image in namespace wardensec that its pod's
// ServiceAccount's list does not hold, on pods, ephemeral containers and every workload template, and leaves other
// namespaces alone. Requests are dry runs unless a test needs a stored object.

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const CHART = readChart(join(ROOT, "charts", "wardensec"));
const REPO = "registry.invalid/wardensec";
const RELEASE = `${REPO}@sha256:${"1".repeat(64)}`;
const TARGET = `${REPO}@sha256:${"2".repeat(64)}`;
const OTHER = `${REPO}@sha256:${"3".repeat(64)}`;

type Obj = Record<string, unknown> & {
  kind: string;
  metadata: { name: string; namespace?: string; [k: string]: unknown };
};
function render(bySa: Record<string, string[]>): Obj[] {
  const values = chartValues(CHART) as { image: { ref: string }; admission: { allowedImageRefsBySa: unknown } };
  values.image.ref = RELEASE;
  values.admission.allowedImageRefsBySa = bySa;
  return renderChart(CHART, values).objects as Obj[];
}
const STEADY = { wardensec: [RELEASE], "wardensec-console": [RELEASE], "wardensec-egress": [RELEASE] };

type PodSpec = { serviceAccountName?: string; containers: Record<string, unknown>[] } & Record<string, unknown>;
const scannerSpec = (objects: Obj[]): PodSpec => {
  const cron = objects.find((o) => o.kind === "CronJob" && o.metadata.name === "wardensec") as unknown as {
    spec: { jobTemplate: { spec: { template: { spec: PodSpec } } } };
  };
  return structuredClone(cron.spec.jobTemplate.spec.template.spec);
};
function pod(name: string, spec: PodSpec, namespace = "wardensec"): Obj {
  return {
    apiVersion: "v1",
    kind: "Pod",
    metadata: {
      name,
      namespace,
      labels: { app: "wardensec" },
      ownerReferences: [
        { apiVersion: "batch/v1", kind: "Job", name: "wardensec-1", uid: "00000000-0000-0000-0000-000000000001" },
      ],
    },
    spec,
  };
}
type Volume = { name: string; projected?: { sources?: Record<string, unknown>[] } };
type Container = { volumeMounts?: { name: string }[] };
// A pod with no ServiceAccount cannot project a token: the API server's validation refuses that (422) before any
// admission policy runs. The no-ServiceAccount case drops the projection and its mounts, so the images policy answers.
function withoutTokenProjection(s: PodSpec): void {
  const volumes = (s.volumes ?? []) as Volume[];
  const gone = new Set(
    volumes.filter((v) => (v.projected?.sources ?? []).some((src) => "serviceAccountToken" in src)).map((v) => v.name),
  );
  s.volumes = volumes.filter((v) => !gone.has(v.name));
  for (const c of [...s.containers, ...((s.initContainers ?? []) as Record<string, unknown>[])] as Container[]) {
    if (c.volumeMounts) c.volumeMounts = c.volumeMounts.filter((m) => !gone.has(m.name));
  }
}
const withImage = (spec: PodSpec, image: string, sa?: string): PodSpec => {
  const s = structuredClone(spec);
  (s.containers[0] as { image: string }).image = image;
  if (sa === undefined) {
    delete s.serviceAccountName;
    withoutTokenProjection(s);
  } else s.serviceAccountName = sa;
  return s;
};

const POLICY = "ValidatingAdmissionPolicy 'wardensec-images'";
const refused = (r: KubeResponse) => r.status >= 400 && JSON.stringify(r.body).includes(POLICY);
const admitted = (r: KubeResponse) => r.status === 201 || r.status === 200;
// What the API server answered, for an assertion's message: its status and the first of its text.
const said = (r: KubeResponse): string => `${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;

const plan = envtestPlan();
describe.skipIf(plan.mode === "skip")(
  `the images policy on a local API server${plan.mode === "skip" ? ` [skipped: ${plan.reason}]` : ""}`,
  () => {
    let server: ApiServer;
    const objects = render(STEADY);
    const spec = scannerSpec(objects);
    const policy = objects.find(
      (o) => o.kind === "ValidatingAdmissionPolicy" && o.metadata.name === "wardensec-images",
    );
    const binding = objects.find(
      (o) => o.kind === "ValidatingAdmissionPolicyBinding" && o.metadata.name === "wardensec-images",
    );
    const create = (o: Obj) => server.create(o, { dryRun: true });

    const selectNamespace = (union: boolean) => {
      const ns = structuredClone(objects.find((o) => o.kind === "Namespace")) as Obj;
      ns.metadata.annotations = {
        "wardensec.ai/current-generation": "2".repeat(64),
        "wardensec.ai/scanner-generation": "2".repeat(64),
        "wardensec.ai/leaving-generation": union ? "0".repeat(64) : "",
      };
      return server.update(ns);
    };
    beforeAll(async () => {
      server = await startApiServer();
      for (const o of objects.filter((x) => x.kind === "Namespace"))
        expect(admitted(await server.create(o))).toBe(true);
      await server.create({ apiVersion: "v1", kind: "Namespace", metadata: { name: "elsewhere" } });
      expect(
        admitted(await server.create(listOutgoingGeneration(policy as Obj, { sha256: "2".repeat(64), image: TARGET }))),
      ).toBe(true);
      expect(admitted(await server.create(binding as Obj))).toBe(true);
      await server.eventually(async () =>
        refused(await create(pod("probe", withImage(spec, OTHER, "wardensec")))) ? true : undefined,
      );
    }, 120_000);
    afterAll(async () => {
      await server?.stop();
    });

    it("accepts ordinary priority and refuses an elevated workload template", async () => {
      const normal = structuredClone(
        objects.find((o) => o.kind === "Deployment" && o.metadata.name === "wardensec-console"),
      ) as Obj;
      expect(admitted(await create(normal))).toBe(true);
      const template = (normal.spec as { template: { spec: Record<string, unknown> } }).template;
      for (const field of [{ priorityClassName: "fixture-class" }, { priority: 1 }]) {
        const next = structuredClone(normal);
        Object.assign((next.spec as typeof normal.spec & { template: typeof template }).template.spec, field);
        const result = await create(next);
        expect(result.status).toBe(403);
        expect(JSON.stringify(result.body)).toContain("ordinary cluster priority");
      }
    });

    it("admits the selected scanner reference and refuses the unselected target", async () => {
      expect(admitted(await create(pod("a", withImage(spec, RELEASE, "wardensec"))))).toBe(true);
      expect(refused(await create(pod("b", withImage(spec, TARGET, "wardensec"))))).toBe(true);
    });

    it("holds the unadopted target to the scanner: the console and the egress refuse it", async () => {
      for (const sa of ["wardensec-console", "wardensec-egress"]) {
        expect(refused(await create(pod("c", withImage(spec, TARGET, sa)))), sa).toBe(true);
        expect(admitted(await create(pod("c", withImage(spec, RELEASE, sa)))), sa).toBe(true);
      }
    });

    it("refuses a tag, another digest, a platform digest and another registry", async () => {
      for (const image of [
        `${REPO}:latest`,
        OTHER,
        `${REPO}@sha256:${"4".repeat(64)}`,
        `registry.example.invalid/wardensec@sha256:${"1".repeat(64)}`,
        `${RELEASE.replace("@", ":v1@")}`,
      ]) {
        const r = await create(pod("d", withImage(spec, image, "wardensec")));
        expect(refused(r), image).toBe(true);
        // The message never carries the attempted image.
        expect(JSON.stringify(r.body)).not.toContain(image);
      }
    });

    it("refuses a pod with no ServiceAccount, or one the map does not name", async () => {
      const none = await create(pod("e", withImage(spec, RELEASE)));
      expect(refused(none), said(none)).toBe(true);
      const unnamed = await create(pod("e", withImage(spec, RELEASE, "someone-else")));
      expect(refused(unnamed), said(unnamed)).toBe(true);
    });

    it("refuses an init container of any other image", async () => {
      const s = withImage(spec, RELEASE, "wardensec");
      s.initContainers = [{ ...(s.containers[0] as object), name: "init", image: OTHER }];
      expect(refused(await create(pod("f", s)))).toBe(true);
    });

    it("refuses an ephemeral container of any other image", async () => {
      const stored = pod("g", withImage(spec, RELEASE, "wardensec"));
      expect(admitted(await server.create(stored))).toBe(true);
      const path = `${await server.path("v1", "Pod", "wardensec", "g")}/ephemeralcontainers`;
      const current = (await server.request("GET", await server.path("v1", "Pod", "wardensec", "g"))).body as Obj & {
        spec: Record<string, unknown>;
      };
      // Restricted-compliant, so the Pod Security admission (which runs first) has nothing to refuse.
      current.spec.ephemeralContainers = [
        {
          name: "debug",
          image: OTHER,
          securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: ["ALL"] }, runAsNonRoot: true },
        },
      ];
      expect(refused(await server.request("PUT", path, current))).toBe(true);
    });

    it("refuses workload templates at creation", async () => {
      const bad = withImage(spec, OTHER, "wardensec");
      const template = { metadata: { labels: { app: "wardensec" } }, spec: bad };
      const workloads: Obj[] = [
        {
          apiVersion: "apps/v1",
          kind: "Deployment",
          metadata: { name: "w", namespace: "wardensec" },
          spec: {
            selector: { matchLabels: { app: "wardensec" } },
            template: { ...template, spec: { ...bad, restartPolicy: "Always" } },
          },
        },
        {
          apiVersion: "batch/v1",
          kind: "Job",
          metadata: { name: "w", namespace: "wardensec" },
          spec: { template },
        },
        {
          apiVersion: "batch/v1",
          kind: "CronJob",
          metadata: { name: "w", namespace: "wardensec" },
          spec: { schedule: "0 * * * *", jobTemplate: { spec: { template } } },
        },
      ];
      for (const w of workloads) expect(refused(await create(w)), w.kind).toBe(true);
      // The chart's own CronJobs, as rendered, are admitted.
      for (const o of objects.filter((x) => x.kind === "CronJob"))
        expect(admitted(await create(o)), o.metadata.name).toBe(true);
    });

    it("admits every entry point of the one image alike, obs and relay included", async () => {
      for (const entry of ["obs", "relay", "egress", "console"]) {
        const s = withImage(spec, RELEASE, "wardensec");
        const c = s.containers[0] as { args: string[] };
        c.args = [...c.args, entry];
        expect(admitted(await create(pod(`h-${entry}`, s))), entry).toBe(true);
      }
    });

    it("leaves other namespaces untouched", async () => {
      expect(admitted(await create(pod("i", withImage(spec, OTHER, "anything"), "elsewhere")))).toBe(true);
    });

    it("keeps a rollout admissible through union then narrow", async () => {
      // Union: both references admitted for the console while it rolls.
      expect(admitted(await selectNamespace(true))).toBe(true);
      await server.eventually(async () =>
        admitted(await create(pod("j", withImage(spec, TARGET, "wardensec-console")))) ? true : undefined,
      );
      expect(admitted(await create(pod("j", withImage(spec, RELEASE, "wardensec-console"))))).toBe(true);
      // Narrow: only the new reference.
      expect(admitted(await selectNamespace(false))).toBe(true);
      await server.eventually(async () =>
        refused(await create(pod("j", withImage(spec, RELEASE, "wardensec-console")))) ? true : undefined,
      );
      expect(admitted(await create(pod("j", withImage(spec, TARGET, "wardensec-console"))))).toBe(true);
    });

    // the Deployment controller scales the old ReplicaSet down with an update of the whole object, whose pod
    // template still holds the old image. Once the lists are narrowed to the new release, refusing that update left
    // the old ReplicaSet at one pod for the whole progress deadline, with no event on the Deployment.
    it("lets the old ReplicaSet scale down after the narrow, and nothing else about it", async () => {
      const replicaSet = (name: string, image: string, replicas: number): Obj => ({
        apiVersion: "apps/v1",
        kind: "ReplicaSet",
        metadata: { name, namespace: "wardensec" },
        spec: {
          replicas,
          selector: { matchLabels: { app: "wardensec-console" } },
          template: {
            metadata: { labels: { app: "wardensec-console" } },
            spec: { ...withImage(spec, image, "wardensec-console"), restartPolicy: "Always" },
          },
        },
      });
      // Union: both releases admitted, the old ReplicaSet exists at two pods.
      expect(admitted(await selectNamespace(true))).toBe(true);
      await server.eventually(async () => (admitted(await create(replicaSet("probe", RELEASE, 0))) ? true : undefined));
      const made = await server.create(replicaSet("old", RELEASE, 2));
      expect(admitted(made), said(made)).toBe(true);
      // Narrow: only the new release.
      expect(admitted(await selectNamespace(false))).toBe(true);
      await server.eventually(async () => (refused(await create(replicaSet("probe", RELEASE, 0))) ? true : undefined));
      const stored = (await server.get("apps/v1", "ReplicaSet", "old", "wardensec")).body as Obj & {
        spec: { replicas: number };
      };
      // The controller's update: the whole object, the replica count lower, the template as stored.
      const scaled = structuredClone(stored);
      scaled.spec.replicas = 1;
      const down = await server.update(scaled);
      expect(admitted(down), said(down)).toBe(true);
      // A template that changes still faces the lists, and so does a new ReplicaSet of the old image.
      const swapped = structuredClone(scaled) as typeof scaled & {
        spec: { template: { spec: { containers: { image: string }[] } } };
      };
      (swapped.spec.template.spec.containers[0] as { image: string }).image = OTHER;
      expect(refused(await server.update(swapped, { dryRun: true }))).toBe(true);
      expect(refused(await create(replicaSet("fresh", RELEASE, 1)))).toBe(true);
      // The pods it would create are checked on their own.
      expect(refused(await create(pod("k", withImage(spec, RELEASE, "wardensec-console"))))).toBe(true);
    });

    // the Job controller removes its tracking finalizer from a finished pod with an update of the whole object, whose
    // images are the old release's once the lists are narrowed; a pod's images change only through an update, so an
    // update that leaves them as stored lets no image in.
    it("lets an old-image pod keep updating after the narrow while its images are as stored", async () => {
      expect(admitted(await selectNamespace(true))).toBe(true);
      await server.eventually(async () =>
        admitted(await create(pod("probe-f", withImage(spec, RELEASE, "wardensec-console")))) ? true : undefined,
      );
      const held = pod("finished", withImage(spec, RELEASE, "wardensec-console"));
      held.metadata.finalizers = ["batch.kubernetes.io/job-tracking"];
      const made = await server.create(held);
      expect(admitted(made), said(made)).toBe(true);
      expect(admitted(await selectNamespace(false))).toBe(true);
      await server.eventually(async () =>
        refused(await create(pod("probe-f", withImage(spec, RELEASE, "wardensec-console")))) ? true : undefined,
      );
      const stored = (await server.get("v1", "Pod", "finished", "wardensec")).body as Obj;
      const released = structuredClone(stored);
      released.metadata.finalizers = [];
      const done = await server.update(released);
      expect(admitted(done), said(done)).toBe(true);
    });

    it("still refuses a pod update that changes an image to one the list lacks", async () => {
      expect(admitted(await selectNamespace(false))).toBe(true);
      await server.eventually(async () =>
        refused(await create(pod("probe-g", withImage(spec, RELEASE, "wardensec-console")))) ? true : undefined,
      );
      const stored = (await server.get("v1", "Pod", "finished", "wardensec")).body as Obj & {
        spec: { containers: { image: string }[] };
      };
      const swapped = structuredClone(stored);
      (swapped.spec.containers[0] as { image: string }).image = OTHER;
      expect(refused(await server.update(swapped, { dryRun: true }))).toBe(true);
    });
  },
);
