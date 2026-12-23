import { isDeepStrictEqual } from "node:util";
import { DescribeTasksCommand } from "@aws-sdk/client-ecs";
import { listAll } from "../collectors/k8s/client.js";
import { scannerWorkerPodUids, scheduledAtPinnedImage, writerInstallOf } from "../gate/kube/rollout.js";
import { STACK_NAMES } from "../install/contract.js";
import { isObject } from "../install/kube/address.js";
import { selectedImages } from "../install/kube/admission-generations.js";
import type { KubeObject } from "../install/kube/client.js";
import { transportFor } from "./collect.js";
import type { Composition } from "./composition.js";
import type { StepContext } from "./lifecycle.js";
import { scanReadPass, scanReadTrust } from "./scan-read.js";
import { type StageDeps, ZERO_DIGEST } from "./steps/common.js";

const pinPattern = /^([a-z0-9][a-z0-9./-]*)@(sha256:[0-9a-f]{64})$/;

// Join the task seen at boot to the role session and the current scanner revision. No environment
// variable is proof of ownership. Recheck the lease ETag last, including after each outbox reservation.
async function proveEcsWriter(ctx: StepContext, c: Composition, deps: StageDeps): Promise<boolean> {
  const { config, home_region: region, ecsWriter } = ctx.run;
  if (
    !ecsWriter ||
    config.hosting !== "ecs" ||
    ctx.signal.aborted ||
    c.imageDigest === ZERO_DIGEST ||
    !/^sha256:[a-f0-9]{64}$/.test(c.imageDigest)
  )
    return false;
  const { task } = ecsWriter;
  const install = config.config.instance_id;
  const account = task.account;
  const prefix = `arn:aws:ecs:${region}:${account}:`;
  if (
    task.region !== region ||
    task.clusterArn !== `${prefix}cluster/wardensec` ||
    !/^[a-f0-9]{32}$/.test(task.taskId) ||
    task.taskArn !== `${prefix}task/wardensec/${task.taskId}` ||
    config.config.state.bucket !== `wardensec-state-${account}-${install}`
  )
    return false;
  const hub = await scanReadTrust("hub_session", () => ctx.broker.hub(ctx.signal));
  if (
    hub.identity_mode !== "ecs-task-role" ||
    hub.account !== account ||
    hub.arn !== `arn:aws:sts::${account}:assumed-role/Wardensec-Hub-ReadOnly/${task.taskId}`
  )
    return false;
  const scope = { account: hub.account, region };
  const cfn = deps.s3Path?.(ctx, scope)?.cfn;
  if (!cfn) return false;
  const ecs = ctx.clients.client("ecs", scope);
  const described = await scanReadPass("cases_and_render_state", () =>
    ecs.send(new DescribeTasksCommand({ cluster: task.clusterArn, tasks: [task.taskArn] }), {
      abortSignal: ctx.signal,
    }),
  );
  const live = described.tasks?.[0];
  const container = live?.containers?.[0];
  const image = `${account}.dkr.ecr.${region}.amazonaws.com/wardensec/${install}/wardensec@${c.imageDigest}`;
  if (
    described.failures?.length ||
    described.tasks?.length !== 1 ||
    !live ||
    live.taskArn !== task.taskArn ||
    live.clusterArn !== task.clusterArn ||
    live.launchType !== "FARGATE" ||
    live.lastStatus !== "RUNNING" ||
    live.desiredStatus !== "RUNNING" ||
    live.containers?.length !== 1 ||
    container?.name !== "container" ||
    container.lastStatus !== "RUNNING" ||
    container.image !== image
  )
    return false;
  const changed = (values: object) =>
    Object.values(values).some((v) => (Array.isArray(v) ? v.length > 0 : v !== undefined));
  const { containerOverrides, ...overrides } = live.overrides ?? {};
  if (changed(overrides) || containerOverrides?.some(({ name, ...values }) => name !== "container" || changed(values)))
    return false;
  const family = `${prefix}task-definition/wardensec-scanner:`;
  if (!live.taskDefinitionArn?.startsWith(family) || !/^[1-9][0-9]*$/.test(live.taskDefinitionArn.slice(family.length)))
    return false;
  const [current, ...more] = await scanReadPass("cases_and_render_state", () =>
    cfn.describeStackResources(STACK_NAMES.runtime, "ScannerTaskDefinition"),
  );
  return (
    more.length === 0 &&
    current?.logicalResourceId === "ScannerTaskDefinition" &&
    current.resourceType === "AWS::ECS::TaskDefinition" &&
    ["CREATE_COMPLETE", "UPDATE_COMPLETE"].includes(current.resourceStatus) &&
    current.physicalResourceId === live.taskDefinitionArn &&
    (await ecsWriter.stillHeld()) &&
    !ctx.signal.aborted
  );
}

// The chart's pin identifies the requested generation. The live admission fence and the bound
// scanner Pod's owner chain establish whether that generation may dispatch.
export async function proveCaseNoticeWriter(ctx: StepContext, c: Composition, deps: StageDeps): Promise<boolean> {
  const { config, env } = ctx.run;
  if (config.hosting === "ecs" || ctx.run.ecsWriter || env.WARDEN_RUNTIME === "ecs")
    return proveEcsWriter(ctx, c, deps).catch(() => false);
  const pin = env.WARDEN_CASE_NOTICE_WRITER;
  const podUid = env.WARDEN_CASE_NOTICE_POD_UID;
  if (!pin || !podUid || c.imageDigest === ZERO_DIGEST || !config.config.kubernetes.enabled) return false;
  const repository = pinPattern.exec(pin)?.[1];
  if (repository === undefined) return false;
  const ns = config.config.namespace;
  try {
    const kube = await transportFor(ctx, c, deps);
    const admission = "/apis/admissionregistration.k8s.io/v1";
    const fence = async () => {
      const read = async (kind: string) => {
        const answer = await kube.get(`${admission}/${kind}/wardensec-images`, undefined, { signal: ctx.signal });
        return answer.status === 200 && isObject(answer.body) ? answer.body : null;
      };
      const [policy, binding, nsRead] = await Promise.all([
        read("validatingadmissionpolicies"),
        read("validatingadmissionpolicybindings"),
        kube.get(`/api/v1/namespaces/${ns}`, undefined, { signal: ctx.signal }),
      ]);
      const bound = fields(binding?.spec);
      const rules = fields(policy?.spec);
      const match = fields(rules.matchConstraints);
      const selector = fields(fields(match.namespaceSelector).matchLabels);
      if (nsRead.status !== 200 || !isObject(nsRead.body)) return null;
      const state = fields(fields(nsRead.body.metadata).annotations);
      const generation = state["wardensec.ai/scanner-generation"];
      if (
        typeof generation !== "string" ||
        !/^[a-f0-9]{64}$/.test(generation) ||
        generation !== state["wardensec.ai/current-generation"]
      )
        return null;
      const allowed = selectedImages(rules, state)?.wardensec;
      const installed = (o: KubeObject | null) =>
        fields(fields(o?.metadata).labels)["wardensec.ai/install-id"] === config.config.instance_id;
      if (
        !installed(policy) ||
        !installed(binding) ||
        writerInstallOf(policy) !== config.config.instance_id ||
        !Array.isArray(allowed) ||
        allowed.length !== 1 ||
        allowed[0] !== pin ||
        rules.failurePolicy !== "Fail" ||
        selector["kubernetes.io/metadata.name"] !== ns ||
        rules.matchConditions !== undefined ||
        bound.policyName !== "wardensec-images" ||
        !isDeepStrictEqual(bound.matchResources, {
          namespaceSelector: { matchLabels: { "kubernetes.io/metadata.name": ns } },
          objectSelector: {},
          matchPolicy: "Equivalent",
          resourceRules: [
            {
              apiGroups: [""],
              apiVersions: ["v1"],
              operations: ["CREATE", "UPDATE"],
              resources: ["pods", "pods/ephemeralcontainers"],
              scope: "Namespaced",
            },
            {
              apiGroups: ["batch"],
              apiVersions: ["v1"],
              operations: ["CREATE", "UPDATE"],
              resources: ["cronjobs", "jobs"],
              scope: "Namespaced",
            },
            {
              apiGroups: ["apps"],
              apiVersions: ["v1"],
              operations: ["CREATE", "UPDATE"],
              resources: ["deployments", "replicasets", "statefulsets", "daemonsets"],
              scope: "Namespaced",
            },
          ],
        }) ||
        bound.paramRef !== undefined ||
        JSON.stringify(bound.validationActions) !== '["Deny"]'
      )
        return null;
      const policyVersion = versionOf(policy);
      const bindingVersion = versionOf(binding);
      const nsVersion = versionOf(nsRead.body);
      return typeof policyVersion === "string" && typeof bindingVersion === "string" && typeof nsVersion === "string"
        ? [generation, nsVersion, policyVersion, bindingVersion]
        : null;
    };
    const beforeFence = await fence();
    if (beforeFence === null) return false;
    const base = `/apis/batch/v1/namespaces/${ns}`;
    const list = async (path: string) => {
      const items: KubeObject[] = [];
      let valid = true;
      let revision: string | undefined;
      const result = await scanReadPass("cases_and_render_state", () =>
        listAll(kube, path, {
          signal: ctx.signal,
          onPage: (page) => {
            if (!page.resource_version || (revision !== undefined && page.resource_version !== revision)) {
              valid = false;
              return false;
            }
            revision = page.resource_version;
            for (const item of page.items) {
              if (isObject(item)) items.push(item as KubeObject);
              else valid = false;
            }
            return valid && page.page < 4;
          },
        }),
      );
      return valid && result.exhausted ? items : null;
    };
    const schedule = async () => {
      const found = await list(`${base}/cronjobs`);
      return ["wardensec"].map((name) => found?.find((job) => fields(job.metadata).name === name) ?? null);
    };
    const before = await schedule();
    if (before.some((job) => typeof versionOf(job) !== "string")) return false;
    const apps = `/apis/apps/v1/namespaces/${ns}`;
    const [jobs, pods, lane, preview] = await Promise.all([
      list(`${base}/jobs`),
      list(`/api/v1/namespaces/${ns}/pods`),
      kube.get(`${apps}/deployments/wardensec-lane`, undefined, { signal: ctx.signal }),
      kube.get(`${apps}/deployments/wardensec-preview`, undefined, { signal: ctx.signal }),
    ]);
    if (jobs === null || pods === null) return false;
    const own = pods.find((pod) => fields(pod.metadata).name === env.HOSTNAME);
    if (
      fields(own?.metadata).uid !== podUid ||
      fields(own?.spec).serviceAccountName !== "wardensec" ||
      fields(own?.status).phase !== "Running"
    )
      return false;
    const job = jobs.find((j) => fields(j.metadata).uid === controllerOf(own, "Job"));
    const scheduleUid = fields(before[0]?.metadata).uid;
    if (job === undefined || typeof scheduleUid !== "string" || controllerOf(job, "CronJob") !== scheduleUid)
      return false;
    const workers = [lane, preview].flatMap((r) => (r.status === 200 && isObject(r.body) ? [r.body] : []));
    const readOnly =
      workers.length === 0 ? new Set() : scannerWorkerPodUids(workers, (await list(`${apps}/replicasets`)) ?? [], pods);
    const [after, afterFence] = await Promise.all([schedule(), fence()]);
    const runtimeImages = new Set([pin, `${repository}@${c.imageDigest}`]);
    return (
      fields(fields(own?.metadata).annotations)["wardensec.ai/writer-generation"] === beforeFence[0] &&
      afterFence !== null &&
      beforeFence.every((v, i) => v === afterFence[i]) &&
      before.every((job, i) => versionOf(job) === versionOf(after[i])) &&
      scheduledAtPinnedImage(after, jobs, pods, pin, runtimeImages, readOnly)
    );
  } catch {
    return false;
  }
}

const fields = (v: unknown) => (isObject(v) ? v : {});
const versionOf = (o: KubeObject | null | undefined) => fields(o?.metadata).resourceVersion;

function controllerOf(o: KubeObject | undefined, kind: string) {
  const refs = fields(o?.metadata).ownerReferences;
  if (!Array.isArray(refs)) return undefined;
  const controllers = refs.map(fields).filter((r) => r.controller === true);
  return controllers.length === 1 && controllers[0]?.kind === kind ? controllers[0].uid : undefined;
}
