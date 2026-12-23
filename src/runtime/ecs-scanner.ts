import { DescribeTaskDefinitionCommand, DescribeTasksCommand, type ECSClient } from "@aws-sdk/client-ecs";
import { GetCallerIdentityCommand } from "@aws-sdk/client-sts";
import type { FoldState } from "../authority/kernel/fold.js";
import { ClientFactory } from "../aws/clients.js";
import { hubRoleArn, parseCallerArn } from "../aws/identity.js";
import { detectIdentityMode } from "../aws/identity-mode.js";
import { systemClock } from "../aws/ratelimit.js";
import { readEcsCredentials } from "../awslite/ecs-credentials.js";
import { checkStocked, type ReleaseStore } from "../gate/release-load.js";
import {
  ECS_SCANNER_AUTHORITY,
  ECS_SCANNER_BOOT_PREFIX,
  ecsScannerAuthorityBucket,
  ecsScannerBootDocs,
} from "../install/gate-docs.js";
import { INSTALL_ID_SHAPE } from "../install/hub-names.js";
import type { ValueEnv } from "../install/param-sources.js";
import { Region, sha256Hex } from "../model/primitives.js";
import { ulid } from "../model/ulid.js";
import { builtInRootBytes } from "../release/builtin-root.js";
import type { ReleaseText } from "../release/text.js";

const TASK_ID = /^[0-9a-f]{32}$/;
const AWS_READ_TIMEOUT_MS = 15_000;

type Profile = "full" | "log";
const PROFILES = ["full", "log"] as const;
const MAX_CONFIG_BYTES = 64 * 1024;
const HEX64 = /^[0-9a-f]{64}$/;
const VERSION_ID = /^[!-~]{1,1024}$/;

type BootPin = { readonly sha256: string; readonly versionId: string };
type BootObjectRead = {
  readonly bucket: string;
  readonly expectedBucketOwner: string;
  readonly key: string;
  readonly versionId: string;
  readonly maxBytes: number;
};

/** The active applied ECS scanner record, from the install gate's protected state. */
export interface EcsScannerDeployment {
  readonly runtime: "ecs";
  readonly workload: "wardensec";
  readonly account: string;
  readonly region: string;
  readonly installId: string;
  /** Generation of the applied ECS workload and its role names. */
  readonly generation: number;
  /** Generation of the signed authority installation and its bucket. */
  readonly authorityGeneration: number;
  readonly authorityLayout: typeof ECS_SCANNER_AUTHORITY.layout;
  readonly authorityReader: typeof ECS_SCANNER_AUTHORITY.reader;
  readonly genesisSha256: string;
  readonly releaseSha256: string;
  readonly clusterArn: string;
  readonly taskDefinitionArn: string;
  readonly taskRoleArn: string;
  readonly taskRoleId: string;
  readonly boot: Readonly<Record<Profile, BootPin>>;
  readonly watchedClusters: readonly string[];
}

export interface EcsScannerInstallation {
  readonly deployment: EcsScannerDeployment;
  readonly fold: Pick<FoldState, "status" | "degraded" | "install" | "trust">;
  readonly values: Pick<ValueEnv, "context" | "outputs" | "estate">;
  readonly releaseStore: Pick<ReleaseStore, "get" | "list">;
  readonly readBootObject: (
    request: BootObjectRead,
  ) => Promise<{ readonly versionId: string | null; readonly bytes: Uint8Array } | null>;
}

/**
 * Resolve the current install via the protected base/hub and the gate's applied deployment record. Use the existing
 * authority fold, gate value sources and install-owned stores. The record must come from the signed workload
 * contract and the gate's authorized apply and readback. The reader uses separate credentials and must send
 * ExpectedBucketOwner and the exact version to S3, then return the version from S3's reply.
 */
export type ReadEcsScannerInstallation = () => Promise<EcsScannerInstallation | null>;

export const ECS_SCANNER_REFUSALS = {
  installation: "the active scanner deployment could not be read from the installation",
  binding: "ECS scanner deployment differs from the active installation or adopted release",
  release: "the adopted release could not be verified from the installation release store",
  config: "scanner config differs from the installed configuration or its content address",
  kubernetes: "enrolled Kubernetes sensors require a trusted scanner adapter",
  identity: "the task revision, release image or scanner role session could not be verified",
  fence: "verified startup requires a generation-bound writer fence before scanner secrets or cadence can be opened",
} as const;

type Refusal = Exclude<keyof typeof ECS_SCANNER_REFUSALS, "fence">;
type Startup =
  | { readonly ok: false; readonly reason: Refusal }
  | { readonly ok: true; readonly kubernetes: "unenrolled" };

// These hints only select the verification path. They supply none of its evidence.
export function ecsScannerRequested(env: NodeJS.ProcessEnv): boolean {
  return (
    env.WARDEN_RUNTIME === "ecs" ||
    env.AWS_EXECUTION_ENV === "AWS_ECS_FARGATE" ||
    env.AWS_EXECUTION_ENV === "AWS_ECS_EC2" ||
    env.ECS_CONTAINER_METADATA_URI_V4 !== undefined ||
    env.ECS_CONTAINER_METADATA_URI !== undefined ||
    detectIdentityMode(env) === "ecs-task-role"
  );
}

function installationMatches({ deployment: d, fold, values }: EcsScannerInstallation): boolean {
  const { install, trust } = fold;
  const { account, installId, generation, authorityGeneration, region } = d;
  const ecs = `arn:aws:ecs:${region}:${account}`;
  const name = `wardensec-${installId}-g${generation}`;
  const taskFamily = `${ecs}:task-definition/${name}-wardensec:`;
  return (
    d.runtime === "ecs" &&
    d.workload === "wardensec" &&
    fold.status === "folded" &&
    fold.degraded === null &&
    install !== null &&
    /^\d{12}$/.test(account) &&
    Region.safeParse(region).success &&
    INSTALL_ID_SHAPE.test(installId) &&
    Number.isInteger(generation) &&
    generation >= 1 &&
    generation <= 999_999_999 &&
    authorityGeneration === ECS_SCANNER_AUTHORITY.generation &&
    d.authorityLayout === ECS_SCANNER_AUTHORITY.layout &&
    d.authorityReader === ECS_SCANNER_AUTHORITY.reader &&
    install.hub_account_id === account &&
    install.instance_id === installId &&
    install.generation === authorityGeneration &&
    HEX64.test(d.genesisSha256) &&
    install.genesis_hash === d.genesisSha256 &&
    HEX64.test(d.releaseSha256) &&
    trust.adopted?.release_sha256 === d.releaseSha256 &&
    values.context.accountId === account &&
    values.context.region === region &&
    values.context.hosting === "ecs" &&
    values.outputs.base?.InstallId === installId &&
    values.outputs.base?.ReleaseBucketName === `wardensec-release-${account}-${installId}` &&
    values.outputs.hub?.StateBucketName === `wardensec-state-${account}-${installId}` &&
    values.outputs.hub?.AuthorityBucketName === ecsScannerAuthorityBucket(account, installId) &&
    values.outputs.hub?.LedgerLogGroupArn ===
      `arn:aws:logs:${region}:${account}:log-group:/wardensec/ledger/${installId}:*` &&
    d.clusterArn === `${ecs}:cluster/${name}` &&
    d.taskDefinitionArn.startsWith(taskFamily) &&
    /^[1-9][0-9]*$/.test(d.taskDefinitionArn.slice(taskFamily.length)) &&
    d.taskRoleArn === `arn:aws:iam::${account}:role/${name}-scanner` &&
    /^AROA[A-Z0-9]+$/.test(d.taskRoleId)
  );
}

async function bootObjectsMatch(i: EcsScannerInstallation): Promise<boolean> {
  const d = i.deployment;
  const docs = ecsScannerBootDocs(i.values);
  if (!docs.ok) return false;
  const prefix = `${ECS_SCANNER_BOOT_PREFIX}g${d.authorityGeneration}/g${d.generation}/${d.releaseSha256}`;
  const reads: { request: BootObjectRead; expected: Buffer }[] = [];
  for (const profile of PROFILES) {
    const pin = d.boot?.[profile];
    const expected = Buffer.from(docs[profile]);
    if (
      pin == null ||
      typeof pin.versionId !== "string" ||
      pin.versionId === "null" ||
      !VERSION_ID.test(pin.versionId) ||
      expected.byteLength > MAX_CONFIG_BYTES ||
      pin.sha256 !== sha256Hex(expected)
    )
      return false;
    reads.push({
      expected,
      request: {
        bucket: `wardensec-release-${d.account}-${d.installId}`,
        expectedBucketOwner: d.account,
        key: `${prefix}/${profile}/${pin.sha256}.json`,
        versionId: pin.versionId,
        maxBytes: MAX_CONFIG_BYTES,
      },
    });
  }
  for (const { request, expected } of reads) {
    const object = await i.readBootObject(request);
    // The independently rendered bytes are the complete v1 layout. The S3 version must also match the applied pin.
    if (
      object === null ||
      object.versionId !== request.versionId ||
      object.bytes.byteLength !== expected.byteLength ||
      !expected.equals(object.bytes)
    )
      return false;
  }
  return true;
}

function hasOverrides(values: object): boolean {
  return Object.values(values).some((value) => (Array.isArray(value) ? value.length > 0 : value !== undefined));
}

// ECS can still report an activating task after the scanner process starts. Re-read the same scoped task
// under one deadline. A missing response, different revision or stopped task never satisfies verification.
async function runningScanner(ecs: ECSClient, d: EcsScannerDeployment, taskArn: string, signal: AbortSignal) {
  const command = new DescribeTasksCommand({ cluster: d.clusterArn, tasks: [taskArn] });
  for (const delay of [0, 1000, 2000, 4000, 8000]) {
    if (delay > 0) await systemClock.sleep(delay, signal);
    const { tasks, failures } = await ecs.send(command, { abortSignal: signal });
    const task = tasks?.[0];
    if (
      (failures?.length ?? 0) !== 0 ||
      tasks?.length !== 1 ||
      task?.taskArn !== taskArn ||
      task.clusterArn !== d.clusterArn ||
      task.taskDefinitionArn !== d.taskDefinitionArn ||
      task.launchType !== "FARGATE" ||
      task.desiredStatus !== "RUNNING"
    )
      return null;
    if (task.lastStatus === "RUNNING") return task;
    if (task.lastStatus !== "ACTIVATING" && task.lastStatus !== "PENDING" && task.lastStatus !== "PROVISIONING")
      return null;
  }
  return null;
}

/** The task ID is the ECS-issued role session name. Join it to the applied cluster, never to metadata. */
async function taskImageMatches(
  d: EcsScannerDeployment,
  image: ReleaseText["image"],
  env: NodeJS.ProcessEnv,
): Promise<boolean> {
  const creds = await readEcsCredentials(env, (url) =>
    fetch(url, { redirect: "error", signal: AbortSignal.timeout(5000) }),
  );
  if (creds.expiration.getTime() <= Date.now()) return false;
  // Use the same credential snapshot throughout the proof, with no fallback to ambient credentials or custom endpoints.
  const clients = new ClientFactory({ runId: ulid(Date.now()), env, ignoreConfiguredEndpointUrls: true });
  const scope = { account: d.account, region: d.region, credentials: async () => creds };
  const readDeadline = () => ({ abortSignal: AbortSignal.timeout(AWS_READ_TIMEOUT_MS) });
  try {
    const { Account, Arn, UserId } = await clients
      .client("sts", scope)
      .send(new GetCallerIdentityCommand({}), readDeadline());
    const caller = Arn === undefined ? null : parseCallerArn(Arn);
    const taskId = caller?.session_name;
    if (
      taskId === undefined ||
      !TASK_ID.test(taskId) ||
      Account !== d.account ||
      caller?.service !== "sts" ||
      caller.type !== "assumed-role" ||
      hubRoleArn(caller) !== d.taskRoleArn ||
      Arn !== `arn:aws:sts::${d.account}:assumed-role/${caller.name}/${taskId}` ||
      UserId !== `${d.taskRoleId}:${taskId}`
    ) {
      return false;
    }

    const ecs = clients.client("ecs", scope);
    const clusterName = d.clusterArn.slice(d.clusterArn.lastIndexOf("/") + 1);
    const taskArn = `arn:aws:ecs:${d.region}:${d.account}:task/${clusterName}/${taskId}`;
    const task = await runningScanner(ecs, d, taskArn, AbortSignal.timeout(30_000));
    const running = task?.containers?.[0];
    if (
      task === null ||
      task.containers?.length !== 1 ||
      running?.name !== d.workload ||
      running.lastStatus !== "RUNNING"
    ) {
      return false;
    }
    // ECS can return name-only entries when there is no container override. Refuse changes to the applied process
    // or role even when the task still uses the same image and task-definition revision.
    const { containerOverrides, ...taskOverrides } = task.overrides ?? {};
    if (
      hasOverrides(taskOverrides) ||
      containerOverrides?.some(({ name, ...values }) => name !== d.workload || hasOverrides(values))
    ) {
      return false;
    }

    const { taskDefinition: def } = await ecs.send(
      new DescribeTaskDefinitionCommand({ taskDefinition: d.taskDefinitionArn }),
      readDeadline(),
    );
    const platform = def?.runtimePlatform;
    const container = def?.containerDefinitions?.[0];
    if (
      def?.taskDefinitionArn !== d.taskDefinitionArn ||
      def.status !== "ACTIVE" ||
      def.taskRoleArn !== d.taskRoleArn ||
      def.networkMode !== "awsvpc" ||
      !def.requiresCompatibilities?.includes("FARGATE") ||
      platform?.operatingSystemFamily !== "LINUX" ||
      def.containerDefinitions?.length !== 1 ||
      container?.name !== d.workload ||
      !container.image?.endsWith(`@${image.index}`)
    ) {
      return false;
    }
    const cpu = platform.cpuArchitecture;
    const architecture = cpu === "ARM64" ? "linux/arm64" : cpu === "X86_64" ? "linux/amd64" : null;
    return (
      architecture !== null &&
      running.imageDigest !== undefined &&
      running.imageDigest === image.platforms[architecture]?.manifest
    );
  } finally {
    clients.destroy();
  }
}

export async function verifyEcsScannerStartup(
  env: NodeJS.ProcessEnv,
  readInstallation?: ReadEcsScannerInstallation,
): Promise<Startup> {
  let reason: Refusal = "installation";
  try {
    const i = await readInstallation?.();
    if (i == null) return { ok: false, reason };
    reason = "binding";
    if (!installationMatches(i)) return { ok: false, reason };
    const d = i.deployment;

    reason = "kubernetes";
    if (!Array.isArray(d.watchedClusters) || d.watchedClusters.length !== 0) return { ok: false, reason };

    reason = "release";
    const root = builtInRootBytes();
    if (root === null) return { ok: false, reason };
    // Use the install gate's stored index. Startup never supplies another index or writes one.
    const checked = await checkStocked(i.releaseStore, {
      release_sha256: d.releaseSha256,
      index_chain: [],
      storedIndexOnly: true,
      builtInRoot: root,
    });
    if (!checked.ok || checked.release.release_sha256 !== d.releaseSha256) return { ok: false, reason };
    const release = checked.release;
    const adopted = i.fold.trust.adopted;
    if (
      adopted === null ||
      release.text.release.slice(1) !== adopted.version.replace(/^v/, "") ||
      release.manifest.files["authority-kernel.js"]?.sha256 !== adopted.kernel_sha256
    )
      return { ok: false, reason };

    reason = "config";
    if (!(await bootObjectsMatch(i))) return { ok: false, reason };

    reason = "identity";
    if (!(await taskImageMatches(d, release.text.image, env))) return { ok: false, reason };

    return { ok: true, kubernetes: "unenrolled" };
  } catch {
    // No proof or underlying error payload is printed. The reason names the failed contract.
    return { ok: false, reason };
  }
}
