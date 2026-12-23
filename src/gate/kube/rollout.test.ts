import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../../chart/render.js";
import type { KubeObject } from "../../install/kube/client.js";
import type { ReleaseText } from "../../release/text.js";
import { narrowHold, type RolloutReading } from "./hands.js";
import {
  podWords,
  proveDeployment,
  rolloutCensus,
  scannerDrained,
  scannerWorkerPodUids,
  scheduleDifference,
  scheduleHolding,
  strayScanWorkload,
} from "./rollout.js";

describe("scanner drain with both workers still serving", () => {
  it.each(["lane", "preview"])(
    "exempts the rendered %s process with its live ancestry and holds a changed launch or owner",
    (name) => {
      const chart = readChart(fileURLToPath(new URL("../../../charts/wardensec", import.meta.url)));
      const lane = renderChart(chart, chartValues(chart)).objects.find(
        (obj) => obj.kind === "Deployment" && (obj.metadata as { name?: string }).name === `wardensec-${name}`,
      ) as KubeObject;
      lane.metadata = { ...(lane.metadata as object), uid: "lane" };
      const template = (lane.spec as { template: { spec: object } }).template;
      if (name === "preview")
        expect(template.spec).toMatchObject({
          containers: [
            { args: expect.arrayContaining(["--max-old-space-size=320"]), resources: { limits: { memory: "512Mi" } } },
          ],
        });
      const replicaSet = {
        metadata: { uid: "lane-rs", ownerReferences: [{ controller: true, kind: "Deployment", uid: "lane" }] },
        spec: { template },
      };
      const pod = {
        metadata: { uid: "lane-pod", ownerReferences: [{ controller: true, kind: "ReplicaSet", uid: "lane-rs" }] },
        spec: template.spec,
        status: { phase: "Running" },
      };
      const drained = (candidate: KubeObject) =>
        scannerDrained([], [candidate], [], scannerWorkerPodUids([lane], [replicaSet], [candidate]));
      expect(drained(pod)).toBe(true);
      if (name === "preview") {
        // During upgrade the old ReplicaSet and its pod still use the previous heap size.
        const previous = structuredClone(template) as { spec: { containers: [{ args: string[] }] } };
        const args = previous.spec.containers[0].args;
        const heap = args.indexOf("--max-old-space-size=320");
        args[heap] = "--max-old-space-size=384";
        replicaSet.spec.template = previous;
        const oldPod = { ...pod, spec: previous.spec };
        expect(drained(oldPod)).toBe(true);
        args[heap] = "--max-old-space-size=385";
        expect(drained(oldPod)).toBe(false);
        replicaSet.spec.template = template;
      }
      expect(drained({ ...pod, metadata: { uid: "orphan", ownerReferences: [] } })).toBe(false);
      expect(
        drained({
          ...pod,
          spec: { ...pod.spec, containers: [{ args: ["/app/dist/main.js"], command: ["node"] }] },
        }),
      ).toBe(false);
    },
  );
});

// the first live install's narrow stopped with GATE_KUBE_DRIFT three seconds after its Deployments became
// Available: the pod-level proof had not settled yet, and a rollout still converging was coded as drift, which setup
// takes as final. The proof is unchanged; what holds it is now said as it is: converging (asked again) or a real
// difference (stopped at once, in its own words). containerd reports the pulled index digest as the imageID.
describe("the pod-level rollout proof: converging or a real difference", () => {
  const REPO = "111122223333.dkr.ecr.us-east-1.amazonaws.com/wardensec/rjkisplj/wardensec";
  const image = {
    index: `sha256:${"1".repeat(64)}`,
    platforms: { "linux/amd64": { manifest: `sha256:${"2".repeat(64)}`, config: `sha256:${"3".repeat(64)}` } },
  } as unknown as ReleaseText["image"];
  const ref = `${REPO}@${image.index}`;
  type O = Record<string, unknown>;
  const podSpec = (img = ref) => ({
    serviceAccountName: "wardensec-console",
    containers: [{ name: "console", image: img }],
  });
  const live = () => {
    const deployment: KubeObject = {
      kind: "Deployment",
      metadata: {
        name: "wardensec-console",
        uid: "d",
        generation: 1,
        annotations: { "deployment.kubernetes.io/revision": "1" },
      },
      spec: { replicas: 2, template: { spec: podSpec() } },
      status: {
        observedGeneration: 1,
        replicas: 2,
        updatedReplicas: 2,
        readyReplicas: 2,
        availableReplicas: 2,
        conditions: [
          { type: "Available", status: "True" },
          { type: "Progressing", status: "True" },
        ],
      },
    };
    const rs: KubeObject = {
      kind: "ReplicaSet",
      metadata: {
        uid: "rs",
        labels: { "pod-template-hash": "h" },
        annotations: { "deployment.kubernetes.io/revision": "1" },
        ownerReferences: [{ kind: "Deployment", uid: "d", controller: true }],
      },
      spec: { replicas: 2, template: { metadata: { labels: { "pod-template-hash": "h" } }, spec: podSpec() } },
    };
    const pod = (n: number): KubeObject => ({
      kind: "Pod",
      metadata: {
        name: `wardensec-console-h-${n}`,
        uid: `p${n}`,
        labels: { app: "wardensec-console", "pod-template-hash": "h" },
        ownerReferences: [{ kind: "ReplicaSet", uid: "rs", controller: true }],
      },
      spec: podSpec(),
      status: {
        phase: "Running",
        conditions: [{ type: "Ready", status: "True" }],
        containerStatuses: [{ name: "console", ready: true, state: { running: {} }, imageID: `containerd://${ref}` }],
      },
    });
    return { deployment, rs, pods: [pod(1), pod(2)] };
  };
  const census = (w: ReturnType<typeof live>) => rolloutCensus("console", w.deployment, [w.rs], w.pods, REPO, image);
  const container = (pod: KubeObject) => ((pod.status as O).containerStatuses as O[])[0] as O;

  it("settles on pods whose runtime reports the release's index digest, as containerd does", () => {
    expect(census(live())).toEqual({ state: "settled", difference: null, holding: null });
    const w = live();
    container(w.pods[0] as KubeObject).imageID = `${REPO}@${image.platforms["linux/amd64"].manifest}`;
    expect(census(w)).toEqual({ state: "settled", difference: null, holding: null });
    expect(proveDeployment("console", w.deployment, [w.rs], w.pods, REPO, image)).toBe("settled");
  });

  it("names an image pull failure before replica counts settle, without the registry message", () => {
    const w = live();
    const pod = w.pods[1] as KubeObject;
    const waiting = { reason: "ImagePullBackOff", message: "Authorization: Bearer fixture-value-not-a-credential" };
    Object.assign(container(pod), { ready: false, imageID: "", state: { waiting } });
    Object.assign(pod.status as O, { phase: "Pending", conditions: [] });
    const status = w.deployment.status as O;
    status.readyReplicas = 1;
    const holding = "wardensec-console: pod wardensec-console-h-2 cannot pull the signed image (ImagePullBackOff)";
    expect(census(w)).toEqual({ state: "pending", difference: null, holding });

    status.conditions = [{ type: "Progressing", status: "False", reason: "ProgressDeadlineExceeded" }];
    expect(census(w)).toEqual({ state: "failed", difference: null, holding });
    expect(narrowHold(reading({ console: "failed" }, [], [holding]))?.detail).toContain(holding);

    (pod.metadata as O).ownerReferences = [{ kind: "ReplicaSet", uid: "old", controller: true }];
    expect(census(w).holding).toBeNull();
  });

  it("reads a pod still starting, or a status a moment behind, as converging, never as a difference", () => {
    const starting = live();
    const c = container(starting.pods[1] as KubeObject);
    c.ready = false;
    c.imageID = "";
    (starting.pods[1] as KubeObject).status = { ...(starting.pods[1]?.status as O), conditions: [] };
    expect(census(starting)).toEqual({
      state: "pending",
      difference: null,
      holding: "wardensec-console: pod wardensec-console-h-2 is Running, not ready, runtime image not reported yet",
    });
    const behind = live();
    (behind.deployment.status as O).readyReplicas = 1;
    expect(census(behind)).toEqual({
      state: "pending",
      difference: null,
      holding: "wardensec-console: 1 of 2 pods ready, 2 updated, 2 available",
    });
    const stopping = live();
    stopping.pods.push({
      ...structuredClone(stopping.pods[0] as KubeObject),
      metadata: { ...(stopping.pods[0]?.metadata as O), uid: "old", deletionTimestamp: "2026-11-19T13:04:30Z" },
    });
    expect(census(stopping)).toEqual({
      state: "pending",
      difference: null,
      holding: "wardensec-console: pod wardensec-console-h-1 is stopping, or is of an older ReplicaSet",
    });
  });

  it("names a real difference: another runtime image, a pod no ReplicaSet owns, a changed pod template", () => {
    const other = live();
    container(other.pods[0] as KubeObject).imageID = `${REPO}@${image.platforms["linux/amd64"].config}`;
    expect(census(other).difference).toBe(
      "wardensec-console: a pod of its current ReplicaSet runs an image this release does not sign",
    );
    const stray = live();
    stray.pods.push({
      ...structuredClone(stray.pods[0] as KubeObject),
      metadata: { uid: "x", labels: { app: "wardensec-console" } },
    });
    expect(census(stray).difference).toBe(
      "wardensec-console: a pod labelled app=wardensec-console is not owned by any of its ReplicaSets",
    );
    const changed = live();
    (changed.deployment.spec as O).template = { spec: podSpec(`${REPO}@sha256:${"9".repeat(64)}`) };
    expect(census(changed).difference).toBe(
      "wardensec-console: its pod template names another image than this release's",
    );
    for (const w of [other, stray, changed]) expect(census(w).state).toBe("pending");
  });

  const reading = (
    over: Partial<RolloutReading["proof"]> = {},
    differences: string[] = [],
    holding: string[] = [],
  ): RolloutReading => ({
    proof: { console: "settled", egress: "settled", lane: "settled", preview: "settled", scheduled: true, ...over },
    differences,
    holding,
  });

  it("holds the narrow as pending while converging, so setup asks again, and lets a settled proof through", () => {
    expect(narrowHold(reading())).toBeNull();
    expect(narrowHold(reading({ console: "pending", egress: "pending", lane: "pending" }))).toEqual({
      code: "GATE_KUBE_ROLLOUT_PENDING",
      detail:
        "the live pod rollout is not finished for console, egress, lane: not every pod is ready on this release's image yet; both images remain admitted",
    });
    expect(narrowHold(reading({ scheduled: false }))?.code).toBe("GATE_KUBE_ROLLOUT_PENDING");
  });

  it("stops at once on a real difference with its own words, and on a stalled roll with its own code", () => {
    const drift = narrowHold(
      reading({ egress: "pending" }, ["wardensec-egress: its pod template names another image than this release's"]),
    );
    expect(drift).toEqual({
      code: "GATE_KUBE_DRIFT",
      detail:
        "the live pods differ from the release: wardensec-egress: its pod template names another image than this release's; both images remain admitted",
    });
    expect(narrowHold(reading({ lane: "failed" }))).toMatchObject({
      code: "GATE_KUBE_ROLLOUT_STALLED",
      detail: expect.stringMatching(/^the lane rollout stalled: /),
    });
  });

  it("names a CronJob whose job template is not the release's, and only that", () => {
    const cron = (img: string): KubeObject => ({
      kind: "CronJob",
      metadata: { uid: "c" },
      spec: {
        jobTemplate: {
          spec: { template: { spec: { serviceAccountName: "wardensec", containers: [{ image: img }] } } },
        },
      },
    });
    expect(scheduleDifference(["wardensec"], [cron(ref)], REPO, image)).toBeNull();
    expect(scheduleDifference(["wardensec"], [cron(`${REPO}@sha256:${"9".repeat(64)}`)], REPO, image)).toBe(
      "wardensec: its job template names another image or service account than the release's",
    );
    expect(scheduleDifference(["wardensec"], [null], REPO, image)).toBe(
      "wardensec: the CronJob is not in the namespace",
    );
  });
  // A Deployment that is gone, and a Job or pod under the scan account that no scan CronJob or Warden
  // Deployment owns on another image, are differences: no rollout clears them, so they stop at once in their own words.
  it("names a Deployment that is gone as a difference, never a roll to wait on", () => {
    expect(rolloutCensus("egress", null, [], [], REPO, image)).toEqual({
      state: "pending",
      difference: "wardensec-egress: the Deployment is not in the namespace",
      holding: null,
    });
    expect(proveDeployment("egress", null, [], [], REPO, image)).toBe("pending");
  });

  const scanPod = (img: string, owners: O[] = [], phase = "Running", imageID = `containerd://${img}`): KubeObject => ({
    kind: "Pod",
    metadata: { name: "x", uid: "x", ownerReferences: owners },
    spec: { serviceAccountName: "wardensec", containers: [{ name: "x", image: img }] },
    status: { phase, containerStatuses: [{ name: "x", imageID }] },
  });
  const cronJob: KubeObject = { kind: "CronJob", metadata: { name: "wardensec", uid: "cron" }, spec: {} };
  const scanJob = (img: string, owners: O[] = [], status: O = { active: 1 }): KubeObject => ({
    kind: "Job",
    metadata: { name: "wardensec-29000000", uid: "job", ownerReferences: owners },
    spec: { template: { spec: { serviceAccountName: "wardensec", containers: [{ name: "scan", image: img }] } } },
    status,
  });
  const FOREIGN = `docker.io/library/busybox@sha256:${"8".repeat(64)}`;
  const stray = (jobs: KubeObject[], pods: KubeObject[], rs: KubeObject[] = [], deployments: KubeObject[] = []) =>
    strayScanWorkload([cronJob], deployments, rs, jobs, pods, REPO, image);

  it("names a pod under the scan account on another image that nothing of Warden owns", () => {
    expect(stray([], [scanPod(FOREIGN)])).toBe(
      "the pod x runs as wardensec on an image that is not this release's, and no scan CronJob or Warden Deployment owns it",
    );
    // The release's image in the spec, another one reported by the runtime: still not the release's.
    expect(stray([], [scanPod(ref, [], "Running", `${REPO}@${image.platforms["linux/amd64"].config}`)])).toContain(
      "the pod x runs as wardensec",
    );
    // Finished pods are history; the release's own image is not a difference.
    expect(stray([], [scanPod(FOREIGN, [], "Succeeded")])).toBeNull();
    expect(stray([], [scanPod(ref)])).toBeNull();
    const held = narrowHold(reading({ scheduled: false }, [stray([], [scanPod(FOREIGN)]) as string]));
    expect(held?.code).toBe("GATE_KUBE_DRIFT");
    expect(held?.detail).toContain("the pod x runs as wardensec");
  });

  it("names a Job under the scan account on another image that no scan CronJob owns, and leaves the CronJob's own to drain", () => {
    expect(stray([scanJob(FOREIGN)], [])).toBe(
      "the Job wardensec-29000000 runs as wardensec on an image that is not this release's, and no scan CronJob owns it",
    );
    const owned = [{ kind: "CronJob", uid: "cron", controller: true }];
    expect(stray([scanJob(FOREIGN, owned)], [])).toBeNull();
    expect(stray([scanJob(FOREIGN, [], { conditions: [{ type: "Complete", status: "True" }] })], [])).toBeNull();
    // A pod of the CronJob's own Job drains as the rollout finishes.
    const job = scanJob(FOREIGN, owned);
    expect(stray([job], [scanPod(FOREIGN, [{ kind: "Job", uid: "job", controller: true }])])).toBeNull();
    // A pod of a Warden Deployment's ReplicaSet is the Deployment's own rollout.
    const deployment: KubeObject = { kind: "Deployment", metadata: { uid: "lane" } };
    const rs: KubeObject = {
      kind: "ReplicaSet",
      metadata: { uid: "lane-rs", ownerReferences: [{ kind: "Deployment", uid: "lane", controller: true }] },
    };
    const lanePod = scanPod(FOREIGN, [{ kind: "ReplicaSet", uid: "lane-rs", controller: true }]);
    expect(stray([], [lanePod], [rs], [deployment])).toBeNull();
    expect(stray([], [lanePod], [rs], [])).toContain("the pod x runs as wardensec");
  });

  it("names what is still not ready when the rollout is pending, within the install service's 1024 characters", () => {
    const named = narrowHold(
      reading(
        { console: "pending", scheduled: false },
        [],
        [
          "wardensec-console: pod wardensec-console-h-2 is Running, not ready, runtime image not reported yet",
          "scheduled workloads: Job wardensec-29000000, 1 active, runs another image than this release's",
        ],
      ),
    );
    expect(named).toEqual({
      code: "GATE_KUBE_ROLLOUT_PENDING",
      detail:
        "the live pod rollout is not finished for console, scheduled workloads: wardensec-console: pod wardensec-console-h-2 is Running, not ready, runtime image not reported yet; scheduled workloads: Job wardensec-29000000, 1 active, runs another image than this release's; both images remain admitted",
    });
    expect(named?.detail).not.toContain("ask again");
    const long = narrowHold(
      reading(
        { console: "pending" },
        [],
        Array.from({ length: 4 }, () => "y".repeat(600)),
      ),
    );
    expect(long?.detail.length).toBeLessThanOrEqual(1024);
    expect(long?.detail.endsWith("...; both images remain admitted")).toBe(true);
  });

  it("names a scan Job with its active count, and a pod with its phase, readiness and runtime image", () => {
    const owned = [{ kind: "CronJob", uid: "cron", controller: true }];
    const pinnedCron: KubeObject = {
      kind: "CronJob",
      metadata: { name: "wardensec", uid: "cron" },
      spec: {
        jobTemplate: {
          spec: { template: { spec: { serviceAccountName: "wardensec", containers: [{ image: ref }] } } },
        },
      },
    };
    expect(scheduleHolding([pinnedCron], [scanJob(FOREIGN, owned, { active: 2 })], [], REPO, image)).toBe(
      "scheduled workloads: Job wardensec-29000000, 2 active, runs another image than this release's",
    );
    const job = scanJob(ref, owned, { active: 1 });
    const stuck = scanPod(ref, [{ kind: "Job", uid: "job", controller: true }], "Unknown", "");
    expect(scheduleHolding([pinnedCron], [job], [stuck], REPO, image)).toBe(
      "scheduled workloads: pod x is Unknown, not ready, runtime image not reported yet (of Job wardensec-29000000, 1 active)",
    );
    expect(
      scheduleHolding(
        [pinnedCron],
        [job],
        [scanPod(ref, [{ kind: "Job", uid: "job", controller: true }])],
        REPO,
        image,
      ),
    ).toBeNull();
  });

  it("prints a cluster's names and images only in closed forms", () => {
    const odd = scanPod(FOREIGN);
    (odd.metadata as O).name = "Not A Name; rm -rf";
    (odd.status as O).phase = "Weird";
    expect(podWords(odd)).toBe(
      "pod (a name the install service does not print) is in no known phase, not ready, runtime image sha256:888888888888",
    );
    ((odd.status as O).containerStatuses as O[])[0] = { imageID: "docker.io/busybox:latest" };
    expect(podWords(odd)).toContain("runtime image not named by a digest");
  });
});
