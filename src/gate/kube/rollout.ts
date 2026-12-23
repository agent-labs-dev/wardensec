import { isObject } from "../../install/kube/address.js";
import type { KubeObject } from "../../install/kube/client.js";
import type { ReleaseText } from "../../release/text.js";
import type { AdoptionMismatch } from "../adoption-proof.js";

export const ROLLOUT_COMPONENTS = ["console", "egress", "lane", "preview"] as const;
export type RolloutComponent = (typeof ROLLOUT_COMPONENTS)[number];
export type RolloutState = "settled" | "pending" | "failed";
export const ROLLOUT_SCHEDULES = ["wardensec"] as const;
export type RolloutProof = Readonly<Record<RolloutComponent, RolloutState>> & {
  readonly scheduled: boolean;
  readonly egressConfigSha16?: string;
  readonly mismatch?: AdoptionMismatch;
};

const fields = (value: unknown): Record<string, unknown> => (isObject(value) ? value : {});
const rows = (value: unknown): Record<string, unknown>[] => (Array.isArray(value) ? value.map(fields) : []);
const revision = (o: KubeObject) => fields(fields(o.metadata).annotations)["deployment.kubernetes.io/revision"];
const uid = (o: KubeObject) => fields(o.metadata).uid;
const labels = (o: KubeObject) => fields(fields(o.metadata).labels);
const controller = (o: KubeObject, kind: string) => {
  const owners = rows(fields(o.metadata).ownerReferences).filter((r) => r.controller === true);
  return owners.length === 1 && owners[0]?.kind === kind ? owners[0].uid : undefined;
};
const oneContainer = (spec: unknown) => {
  const s = fields(spec);
  const cs = rows(s.containers);
  if (cs.length !== 1 || rows(s.initContainers).length !== 0 || rows(s.ephemeralContainers).length !== 0) return {};
  return cs[0] ?? {};
};
const template = (o: KubeObject) => fields(fields(o.spec).template);

/** The proxy validates the mounted document against this exact digest at startup. */
export function egressConfigPin(spec: unknown): string | null {
  const container = oneContainer(spec);
  const env = rows(container.env).filter((e) => e.name === "WARDEN_EGRESS_CONFIG_SHA16");
  const volumes = rows(fields(spec).volumes).filter((v) => v.name === "allowlist");
  const mounts = rows(container.volumeMounts).filter((m) => m.name === "allowlist");
  const pin = env[0]?.value;
  return env.length === 1 &&
    typeof pin === "string" &&
    /^[a-f0-9]{16}$/.test(pin) &&
    volumes.length === 1 &&
    fields(volumes[0]?.configMap).name === `wardensec-egress-config-${pin}` &&
    mounts.length === 1 &&
    mounts[0]?.mountPath === "/etc/wardensec-egress" &&
    mounts[0]?.readOnly === true
    ? pin
    : null;
}
const runtimePrefix = /^(?:docker-pullable|containerd|docker|cri-o):\/\//;

/**
 * The runtime digests a container of this release may report, in the expected repository: each signed platform
 * manifest, and the signed image index itself. A pod is pulled by the index digest (`${repository}@${image.index}`),
 * and containerd reports that reference as the container's imageID (live pods read the
 * release's index digest), while other runtimes report the platform manifest they resolved. A config digest, another
 * repository or another release is none of these.
 */
export function releaseRuntimeImages(repository: string, image: ReleaseText["image"]): ReadonlySet<string> {
  return new Set([
    `${repository}@${image.index}`,
    ...Object.values(image.platforms).map((p) => `${repository}@${p.manifest}`),
  ]);
}

/**
 * A Deployment's rollout as the hands measure it, and, while it is not settled, whether what holds it is a real
 * difference from the release (a changed object, a wrong image, a pod the Deployment does not own) or a rollout that is
 * still converging (pods starting, old pods stopping, status not yet caught up). The state is exactly
 * proveDeployment's; `difference` only names why, in the install service's own words, and is null while converging.
 */
export interface RolloutCensus {
  readonly egressConfigSha16?: string;
  readonly state: RolloutState;
  readonly mismatch?: AdoptionMismatch;
  readonly difference: string | null;
  /** While converging, the first thing not ready yet, in the install service's own words; null otherwise. */
  readonly holding: string | null;
}

// Names and images the cluster reports are printed only in these closed forms (Principle 10).
const PRINTABLE_NAME = /^[a-z0-9]([-a-z0-9.]{0,78}[a-z0-9])?$/;
const DIGEST = /@(sha256:[0-9a-f]{12})[0-9a-f]{52}$/;
const PHASES = new Set(["Pending", "Running", "Succeeded", "Failed", "Unknown"]);
const count = (v: unknown) => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : 0);
const nameOf = (o: KubeObject) => {
  const n = fields(o.metadata).name;
  return typeof n === "string" && PRINTABLE_NAME.test(n) ? n : "(a name the install service does not print)";
};
const imageWord = (ref: unknown) => {
  if (typeof ref !== "string" || ref === "") return "not reported yet";
  const digest = DIGEST.exec(ref.replace(runtimePrefix, ""))?.[1];
  return digest === undefined ? "not named by a digest" : digest;
};
type ImagePullReason = "ErrImagePull" | "ImagePullBackOff";

function imagePullReason(pod: KubeObject, name: unknown): ImagePullReason | null {
  const container = rows(fields(pod.status).containerStatuses).find((c) => c.name === name);
  const reason = fields(fields(container?.state).waiting).reason;
  return reason === "ErrImagePull" || reason === "ImagePullBackOff" ? reason : null;
}

export function deploymentPullFailure(
  deployment: KubeObject,
  replicaSets: readonly KubeObject[],
  pods: readonly KubeObject[],
  expected: string,
): { pod: KubeObject; reason: ImagePullReason } | null {
  const tpl = oneContainer(fields(template(deployment).spec));
  const owner = uid(deployment);
  const rev = revision(deployment);
  if (tpl.image !== expected || typeof owner !== "string" || typeof rev !== "string") return null;
  const current = replicaSets.filter((rs) => controller(rs, "Deployment") === owner && revision(rs) === rev);
  const rs = current.length === 1 ? uid(current[0] as KubeObject) : null;
  if (typeof rs !== "string") return null;
  for (const pod of pods) {
    if (controller(pod, "ReplicaSet") !== rs || fields(pod.metadata).deletionTimestamp != null) continue;
    const container = oneContainer(pod.spec);
    if (container.name !== tpl.name || container.image !== expected) continue;
    const reason = imagePullReason(pod, tpl.name);
    if (reason !== null) return { pod, reason };
  }
  return null;
}

/** A pod as the waiting words name it: its name, phase, whether it is ready, and the image its runtime reports. */
export function podWords(pod: KubeObject): string {
  const status = fields(pod.status);
  const phase = typeof status.phase === "string" && PHASES.has(status.phase) ? status.phase : "in no known phase";
  const ready = rows(status.conditions).some((c) => c.type === "Ready" && c.status === "True");
  const reported = rows(status.containerStatuses)[0]?.imageID;
  return `pod ${nameOf(pod)} is ${phase}, ${ready ? "ready" : "not ready"}, runtime image ${imageWord(reported)}`;
}

/**
 * Count only ready pods owned by the Deployment's current ReplicaSet. A digest from the CRI
 * must identify a signed image of this release in the expected repository. Pending, terminating,
 * mismatched and older pods all keep the union open, including pods hidden by replica counters.
 */
export function proveDeployment(
  component: RolloutComponent,
  deployment: KubeObject | null,
  replicaSets: readonly KubeObject[],
  pods: readonly KubeObject[],
  repository: string,
  image: ReleaseText["image"],
): RolloutState {
  return rolloutCensus(component, deployment, replicaSets, pods, repository, image).state;
}

const converging = (holding: string): RolloutCensus => ({ state: "pending", difference: null, holding });

export function rolloutCensus(
  component: RolloutComponent,
  deployment: KubeObject | null,
  replicaSets: readonly KubeObject[],
  pods: readonly KubeObject[],
  repository: string,
  image: ReleaseText["image"],
): RolloutCensus {
  const name = `wardensec-${component}`;
  const differs = (what: string): RolloutCensus => ({
    state: "pending",
    difference: `${name}: ${what}`,
    holding: null,
  });
  // The union wrote it and nothing of setup deletes it: a Deployment that is gone is a difference, never a roll.
  if (deployment === null) return differs("the Deployment is not in the namespace");
  const spec = fields(deployment.spec);
  const status = fields(deployment.status);
  const meta = fields(deployment.metadata);
  const specOf = (o: KubeObject) => fields(template(o).spec);
  const tpl = oneContainer(specOf(deployment));
  const account = component === "lane" || component === "preview" ? "wardensec" : `wardensec-${component}`;
  const expected = `${repository}@${image.index}`;
  if (typeof meta.uid !== "string" || typeof meta.generation !== "number") {
    return converging(`${name}: its Deployment is not fully written yet`);
  }
  // The Deployment's own pod template is what the union wrote; anything else is a changed object.
  if (typeof tpl.name !== "string") return differs("its pod template does not run exactly one container");
  if (tpl.image !== expected) return differs("its pod template names another image than this release's");
  if (specOf(deployment).serviceAccountName !== account) {
    return differs(`its pod template runs as another service account than ${account}`);
  }
  if (meta.generation !== status.observedGeneration) {
    return converging(`${name}: its Deployment controller has not yet seen generation ${meta.generation}`);
  }
  const rev = revision(deployment);
  const family = replicaSets.filter((rs) => controller(rs, "Deployment") === meta.uid);
  const current = family.filter((rs) => revision(rs) === rev);
  const rsUid = current.length === 1 && typeof rev === "string" ? uid(current[0] as KubeObject) : null;
  const pull = deploymentPullFailure(deployment, family, pods, expected);
  const pullFailure =
    pull === null ? null : `${name}: pod ${nameOf(pull.pod)} cannot pull the signed image (${pull.reason})`;
  const conditions = rows(status.conditions);
  if (conditions.some((c) => c.type === "Progressing" && c.status === "False")) {
    return { state: "failed", difference: null, holding: pullFailure };
  }
  const replicas = spec.replicas;
  if (
    typeof replicas !== "number" ||
    !Number.isSafeInteger(replicas) ||
    replicas <= 0 ||
    status.replicas !== replicas ||
    status.updatedReplicas !== replicas ||
    status.readyReplicas !== replicas ||
    status.availableReplicas !== replicas ||
    (status.unavailableReplicas ?? 0) !== 0 ||
    !conditions.some((c) => c.type === "Available" && c.status === "True") ||
    typeof rev !== "string" ||
    !/^[1-9][0-9]*$/.test(rev)
  )
    return converging(
      pullFailure ??
        `${name}: ${count(status.readyReplicas)} of ${count(replicas)} pods ready, ${count(status.updatedReplicas)} updated, ${count(status.availableReplicas)} available`,
    );

  // An older ReplicaSet still scaled up or still holding pods: the roll has not finished.
  const older = family.find(
    (rs) => revision(rs) !== rev && (fields(rs.spec).replicas !== 0 || (fields(rs.status).replicas ?? 0) !== 0),
  );
  if (older !== undefined) {
    return converging(
      `${name}: an older ReplicaSet still holds ${count(fields(older.status).replicas)} pods (scaled to ${count(fields(older.spec).replicas)})`,
    );
  }
  if (current.length === 0) return converging(`${name}: no ReplicaSet of revision ${rev} has been read yet`);
  if (current.length > 1) return differs(`more than one of its ReplicaSets claims revision ${rev}`);
  const rs = current[0] as KubeObject;
  const pin = component === "egress" ? egressConfigPin(specOf(deployment)) : null;
  let mounted = pin !== null && egressConfigPin(specOf(rs)) === pin;
  const hash = labels(rs)["pod-template-hash"];
  const rsContainer = oneContainer(specOf(rs));
  if (
    typeof rsUid !== "string" ||
    typeof hash !== "string" ||
    fields(template(rs).metadata).labels === undefined ||
    fields(fields(template(rs).metadata).labels)["pod-template-hash"] !== hash
  )
    return differs("its current ReplicaSet is not one the Deployment controller made");
  if (specOf(rs).serviceAccountName !== account || rsContainer.name !== tpl.name || rsContainer.image !== expected) {
    return differs("its current ReplicaSet's pod template is not the Deployment's");
  }
  if (fields(rs.spec).replicas !== replicas) {
    return converging(`${name}: its current ReplicaSet is scaled to ${count(fields(rs.spec).replicas)} of ${replicas}`);
  }
  const familyIds = new Set(family.map(uid).filter((id): id is string => typeof id === "string"));
  const owned = pods.filter((pod) => {
    const owner = controller(pod, "ReplicaSet");
    return (typeof owner === "string" && familyIds.has(owner)) || labels(pod).app === `wardensec-${component}`;
  });
  const digests = releaseRuntimeImages(repository, image);
  // A real difference anywhere among the pods is named before any count: waiting would not clear it. The first pod
  // still converging is named; the count only when no pod is.
  let holding: string | null = null;
  const seen = new Set<unknown>();
  for (const pod of owned) {
    const id = uid(pod);
    const owner = controller(pod, "ReplicaSet");
    if (typeof owner !== "string" || !familyIds.has(owner)) {
      return differs(`a pod labelled app=${name} is not owned by any of its ReplicaSets`);
    }
    if (typeof id !== "string" || seen.has(id)) {
      holding ??= `${name}: pod ${nameOf(pod)} was read twice or without a uid`;
      continue;
    }
    seen.add(id);
    // A pod of an older ReplicaSet, or one being stopped, leaves as the roll finishes.
    if (fields(pod.metadata).deletionTimestamp != null || owner !== rsUid) {
      holding ??= `${name}: pod ${nameOf(pod)} is stopping, or is of an older ReplicaSet`;
      continue;
    }
    const live = oneContainer(pod.spec);
    if (mounted && egressConfigPin(pod.spec) !== pin) mounted = false;
    if (
      labels(pod)["pod-template-hash"] !== hash ||
      live.name !== tpl.name ||
      live.image !== expected ||
      fields(pod.spec).serviceAccountName !== account
    )
      return differs("a pod of its current ReplicaSet runs another image or service account than the release's");
    const podStatus = fields(pod.status);
    const states = rows(podStatus.containerStatuses);
    const container = states[0];
    const imageID = typeof container?.imageID === "string" ? container.imageID.replace(runtimePrefix, "") : "";
    if (imageID !== "" && !digests.has(imageID)) {
      const observed = /@(sha256:[a-f0-9]{64})$/.exec(imageID)?.[1];
      return {
        ...differs("a pod of its current ReplicaSet runs an image this release does not sign"),
        mismatch:
          observed && observed !== image.index && ![...digests].some((ref) => ref.endsWith(`@${observed}`))
            ? { read: "pod census", expected: image.index, observed }
            : { read: "pod census", expected: "present", observed: "absent" },
      };
    }
    if (
      podStatus.phase !== "Running" ||
      !rows(podStatus.conditions).some((c) => c.type === "Ready" && c.status === "True") ||
      states.length !== 1 ||
      container?.name !== tpl.name ||
      container.ready !== true ||
      !isObject(fields(container.state).running) ||
      imageID === ""
    )
      holding ??= pullFailure ?? `${name}: ${podWords(pod)}`;
  }
  if (owned.length !== replicas) holding ??= `${name}: ${owned.length} pods are read for ${replicas} replicas`;
  return holding === null
    ? { state: "settled", difference: null, holding: null, ...(mounted && pin ? { egressConfigSha16: pin } : {}) }
    : converging(holding);
}

export const CASE_NOTICE_WRITER = "wardensec.ai/case-notice-writer";

export const writerInstallOf = (policy: KubeObject | null) =>
  fields(fields(policy?.metadata).annotations)[CASE_NOTICE_WRITER];

const terminalJob = (job: KubeObject) =>
  rows(fields(job.status).conditions).some(
    (c) => (c.type === "Complete" || c.type === "Failed") && c.status === "True",
  );

const WORKER_BASE_ARGS = [
  "--permission",
  "--allow-fs-read=/app",
  "--allow-fs-read=/var/run/secrets",
  "--allow-fs-read=/etc/wardensec",
  "--allow-fs-read=/tmp",
  "--allow-fs-write=/tmp",
  "--disallow-code-generation-from-strings",
  "--use-env-proxy",
];

const WORKER_ARGS_BY_NAME: Readonly<Record<"wardensec-lane" | "wardensec-preview", readonly (readonly string[])[]>> = {
  "wardensec-lane": [
    [...WORKER_BASE_ARGS, "--max-old-space-size=704", "/app/dist/main.js", "lane"],
    [...WORKER_BASE_ARGS, "--max-old-space-size=352", "/app/dist/main.js", "lane"],
  ],
  // 384 is the preview of v0.1.0-alpha.4 and the v0.1.0 candidates: an upgrade drains beside it.
  "wardensec-preview": [
    [...WORKER_BASE_ARGS, "--max-old-space-size=320", "/app/dist/main.js", "preview", "--watch"],
    [...WORKER_BASE_ARGS, "--max-old-space-size=384", "/app/dist/main.js", "preview", "--watch"],
  ],
};

/** Recognize non-scan workers sharing the scanner account by their exact process and owner chain. */
export function scannerWorkerPodUids(
  deployments: readonly (KubeObject | null)[],
  replicaSets: readonly KubeObject[],
  pods: readonly KubeObject[],
): ReadonlySet<unknown> {
  const out = new Set<unknown>();
  for (const deployment of deployments) {
    if (deployment === null || typeof uid(deployment) !== "string") continue;
    const name = fields(deployment.metadata).name;
    if (name !== "wardensec-lane" && name !== "wardensec-preview") continue;
    const allowedArgs = WORKER_ARGS_BY_NAME[name].map((args) => JSON.stringify(args));
    const matches = (podSpec: unknown) => {
      const container = oneContainer(podSpec);
      return (
        fields(podSpec).serviceAccountName === "wardensec" &&
        container.command === undefined &&
        allowedArgs.includes(JSON.stringify(container.args))
      );
    };
    if (!matches(template(deployment).spec)) continue;
    const sets = new Set(
      replicaSets
        .filter(
          (rs) =>
            typeof uid(rs) === "string" &&
            controller(rs, "Deployment") === uid(deployment) &&
            matches(template(rs).spec),
        )
        .map(uid),
    );
    for (const pod of pods) {
      if (typeof uid(pod) === "string" && matches(pod.spec) && sets.has(controller(pod, "ReplicaSet")))
        out.add(uid(pod));
    }
  }
  return out;
}

export function scannerDrained(
  jobs: readonly KubeObject[],
  pods: readonly KubeObject[],
  schedules: readonly KubeObject[],
  lanePods: ReadonlySet<unknown> = new Set(),
) {
  const owners = new Set(schedules.map(uid));
  return (
    jobs.every(
      (j) =>
        (!owners.has(controller(j, "CronJob")) && fields(template(j).spec).serviceAccountName !== "wardensec") ||
        terminalJob(j),
    ) &&
    pods.every(
      (p) =>
        lanePods.has(uid(p)) ||
        fields(p.spec).serviceAccountName !== "wardensec" ||
        ["Succeeded", "Failed"].includes(String(fields(p.status).phase)),
    )
  );
}

/** A terminal Job is history. Everything else can still create a pod, even when active is zero. */
export function scheduledAtRelease(
  cronJobs: readonly (KubeObject | null)[],
  jobs: readonly KubeObject[],
  pods: readonly KubeObject[],
  repository: string,
  image: ReleaseText["image"],
  lanePods: ReadonlySet<unknown> = new Set(),
): boolean {
  return scheduledAtPinnedImage(
    cronJobs,
    jobs,
    pods,
    `${repository}@${image.index}`,
    releaseRuntimeImages(repository, image),
    lanePods,
  );
}

/**
 * Why the schedules are not at the release, when that is a real difference rather than a Job still draining: a
 * CronJob the union wrote is gone, being deleted, or its job template names another image or service account. Null
 * otherwise; scheduledAtRelease still decides whether they hold.
 */
export function scheduleDifference(
  names: readonly string[],
  cronJobs: readonly (KubeObject | null)[],
  repository: string,
  image: ReleaseText["image"],
): string | null {
  const pinned = `${repository}@${image.index}`;
  for (const [i, c] of cronJobs.entries()) {
    const name = names[i] ?? "a scan CronJob";
    if (c === null) return `${name}: the CronJob is not in the namespace`;
    if (fields(c.metadata).deletionTimestamp != null) return `${name}: the CronJob is being deleted`;
    const podSpec = template(fields(fields(c.spec).jobTemplate) as KubeObject).spec;
    if (fields(podSpec).serviceAccountName !== "wardensec" || oneContainer(podSpec).image !== pinned) {
      return `${name}: its job template names another image or service account than the release's`;
    }
  }
  return null;
}

/**
 * A Job or pod running as the scan ServiceAccount (wardensec) on an image that is not this release's, which no scan
 * CronJob and no Deployment of Warden owns: no rollout makes or removes it, so waiting would not clear it, and it is a
 * difference named at once. Null otherwise; scheduledAtRelease still decides whether the schedules hold. A Job a scan
 * CronJob owns, and a pod of a Warden ReplicaSet, are the rollout's own and drain or roll as it finishes.
 */
export function strayScanWorkload(
  cronJobs: readonly (KubeObject | null)[],
  deployments: readonly (KubeObject | null)[],
  replicaSets: readonly KubeObject[],
  jobs: readonly KubeObject[],
  pods: readonly KubeObject[],
  repository: string,
  image: ReleaseText["image"],
): string | null {
  const pinned = `${repository}@${image.index}`;
  const runtime = releaseRuntimeImages(repository, image);
  const ids = (os: readonly (KubeObject | null)[]) =>
    new Set(os.flatMap((o) => (o !== null && typeof uid(o) === "string" ? [uid(o)] : [])));
  const schedules = ids(cronJobs);
  const deploymentIds = ids(deployments);
  const known = (os: readonly KubeObject[]): ReadonlySet<unknown> =>
    new Set<unknown>(os.map(uid).filter((id) => typeof id === "string"));
  const wardenSets = known(replicaSets.filter((rs) => deploymentIds.has(controller(rs, "Deployment"))));
  const scanJobs = known(jobs.filter((j) => schedules.has(controller(j, "CronJob"))));
  const scanAccount = (podSpec: unknown) => fields(podSpec).serviceAccountName === "wardensec";
  for (const job of jobs) {
    const podSpec = template(job).spec;
    if (terminalJob(job) || !scanAccount(podSpec) || scanJobs.has(uid(job))) continue;
    if (oneContainer(podSpec).image !== pinned) {
      return `the Job ${nameOf(job)} runs as wardensec on an image that is not this release's, and no scan CronJob owns it`;
    }
  }
  for (const pod of pods) {
    const status = fields(pod.status);
    if (status.phase === "Succeeded" || status.phase === "Failed" || !scanAccount(pod.spec)) continue;
    if (scanJobs.has(controller(pod, "Job")) || wardenSets.has(controller(pod, "ReplicaSet"))) continue;
    const reported = rows(status.containerStatuses).map((c) => c.imageID);
    const foreignRuntime = reported.some(
      (id) => typeof id === "string" && id !== "" && !runtime.has(id.replace(runtimePrefix, "")),
    );
    if (oneContainer(pod.spec).image !== pinned || foreignRuntime) {
      return `the pod ${nameOf(pod)} runs as wardensec on an image that is not this release's, and no scan CronJob or Warden Deployment owns it`;
    }
  }
  return null;
}

/**
 * While the schedules are not at the release and nothing differs, the first Job or pod still in the way, by name: a
 * Job with its active count, a pod with its phase, readiness and runtime image. Null when none is named.
 */
export function scheduleHolding(
  cronJobs: readonly (KubeObject | null)[],
  jobs: readonly KubeObject[],
  pods: readonly KubeObject[],
  repository: string,
  image: ReleaseText["image"],
  lanePods: ReadonlySet<unknown> = new Set(),
): string | null {
  const pinned = `${repository}@${image.index}`;
  const runtime = releaseRuntimeImages(repository, image);
  const holds = (podSpec: unknown) =>
    fields(podSpec).serviceAccountName === "wardensec" && oneContainer(podSpec).image === pinned;
  const owners = new Set(cronJobs.flatMap((c) => (c === null ? [] : [uid(c)])));
  const jobsById = new Map(jobs.map((j) => [uid(j), j]));
  const jobWords = (job: KubeObject) => `Job ${nameOf(job)}, ${count(fields(job.status).active)} active`;
  const active = new Set<unknown>();
  for (const job of jobs) {
    const podSpec = template(job).spec;
    if (!owners.has(controller(job, "CronJob")) && fields(podSpec).serviceAccountName !== "wardensec") continue;
    if (terminalJob(job)) continue;
    if (!holds(podSpec)) return `scheduled workloads: ${jobWords(job)}, runs another image than this release's`;
    active.add(uid(job));
  }
  for (const pod of pods) {
    const owner = controller(pod, "Job");
    const status = fields(pod.status);
    if (
      lanePods.has(uid(pod)) ||
      status.phase === "Succeeded" ||
      status.phase === "Failed" ||
      (!active.has(owner) && fields(pod.spec).serviceAccountName !== "wardensec")
    )
      continue;
    const job = jobsById.get(owner);
    const of = job === undefined ? "" : ` (of ${jobWords(job)})`;
    const statuses = rows(status.containerStatuses);
    const reported = (c: Record<string, unknown> | undefined) =>
      typeof c?.imageID === "string" && runtime.has(c.imageID.replace(runtimePrefix, ""));
    const fine =
      holds(pod.spec) &&
      (status.phase === "Pending"
        ? statuses.every((c) => c.imageID == null || c.imageID === "" || reported(c))
        : status.phase === "Running" && statuses.length === 1 && reported(statuses[0]));
    if (!fine) return `scheduled workloads: ${podWords(pod)}${of}`;
  }
  return null;
}

export function scheduledAtPinnedImage(
  cronJobs: readonly (KubeObject | null)[],
  jobs: readonly KubeObject[],
  pods: readonly KubeObject[],
  pinnedImage: string,
  runtimeImages: ReadonlySet<string>,
  lanePods: ReadonlySet<unknown> = new Set(),
): boolean {
  const holds = (podSpec: unknown) =>
    fields(podSpec).serviceAccountName === "wardensec" && oneContainer(podSpec).image === pinnedImage;
  if (
    cronJobs.some(
      (c) =>
        c === null ||
        typeof uid(c) !== "string" ||
        fields(c.metadata).deletionTimestamp != null ||
        !holds(template(fields(fields(c.spec).jobTemplate) as KubeObject).spec),
    )
  )
    return false;
  const owners = new Set(cronJobs.flatMap((c) => (c === null ? [] : [uid(c)])));
  const active = new Set<unknown>();
  for (const job of jobs) {
    const podSpec = template(job).spec;
    if (!owners.has(controller(job, "CronJob")) && fields(podSpec).serviceAccountName !== "wardensec") continue;
    if (terminalJob(job)) continue;
    if (!holds(podSpec)) return false;
    active.add(uid(job));
  }
  return pods.every((pod) => {
    const owner = controller(pod, "Job");
    const status = fields(pod.status);
    if (
      lanePods.has(uid(pod)) ||
      status.phase === "Succeeded" ||
      status.phase === "Failed" ||
      (!active.has(owner) && fields(pod.spec).serviceAccountName !== "wardensec")
    )
      return true;
    if (!holds(pod.spec)) return false;
    const statuses = rows(status.containerStatuses);
    if (status.phase === "Pending") {
      return statuses.every(
        (c) =>
          c.imageID == null ||
          c.imageID === "" ||
          (typeof c.imageID === "string" && runtimeImages.has(c.imageID.replace(runtimePrefix, ""))),
      );
    }
    if (status.phase !== "Running") return false;
    const id = statuses[0]?.imageID;
    return statuses.length === 1 && typeof id === "string" && runtimeImages.has(id.replace(runtimePrefix, ""));
  });
}
