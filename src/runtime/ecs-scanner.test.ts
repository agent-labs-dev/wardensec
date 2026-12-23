import { Readable } from "node:stream";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { systemClock } from "../aws/ratelimit.js";
import { COMMANDS } from "../cli/commands.js";
import { dispatch, ledgerLicenseSource } from "../cli/dispatch.js";
import type { CommandHandler } from "../cli/types.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { BUILT_IN, Bucket, indexText, release, stock } from "../gate/__fixtures__/stocked.js";
import { loadRelease } from "../gate/release-load.js";
import { ACCOUNT, fullEnv, REGION } from "../install/__fixtures__/value-env.js";
import { ecsScannerBootDocs } from "../install/gate-docs.js";
import { MINIMAL_CONFIG_YAML } from "../model/__fixtures__/samples.js";
import { ExitCode } from "../model/exit.js";
import { sha256Hex } from "../model/primitives.js";
import { RoutingHttpHandler } from "../net/http.js";
import { silentLog } from "../state/__fixtures__/fakes.js";
import { keeperId, Ledger, newKey, ORIGIN, RP_ID } from "../testing/authority-ledger.js";
import type { EcsScannerDeployment, EcsScannerInstallation } from "./ecs-scanner.js";

// Exercise the real stocked-release verifier with the repository's signed test release and test trust root.
vi.mock("../release/builtin-root.js", async () => ({
  builtInRootBytes: () => BUILT_IN,
}));
vi.mock("../gate/release-load.js", async (importOriginal) => {
  const mod = await importOriginal<typeof import("../gate/release-load.js")>();
  return {
    ...mod,
    checkStocked: (store: Parameters<typeof mod.checkStocked>[0], input: Parameters<typeof mod.checkStocked>[1]) =>
      mod.checkStocked(store, { ...input, allowTestRoots: true }),
  };
});

const taskId = "a".repeat(32);
const name = "wardensec-abcdefgh-g2";
const role = `${name}-scanner`;
const ecs = `arn:aws:ecs:${REGION}:${ACCOUNT}`;
const roleId = "AROA0123456789EXAMPLE";
const taskArn = `${ecs}:task/${name}/${taskId}`;
const accessKey = "ASIA0123456789EXAMPLE";
const credentialFetch = vi.fn<typeof fetch>();

class ElectedLedger extends Ledger {
  override get bucket(): string {
    return `wardensec-authority-${this.account}-${this.instance}-g01-e1`;
  }
}

function stubAws() {
  return vi.spyOn(RoutingHttpHandler.prototype, "handle").mockRejectedValue(new Error("unexpected AWS request"));
}

let aws: ReturnType<typeof stubAws>;

beforeEach(() => {
  aws = stubAws();
  vi.stubGlobal("fetch", credentialFetch);
  credentialFetch.mockReset().mockImplementation(async () =>
    Response.json({
      AccessKeyId: accessKey,
      SecretAccessKey: "s".repeat(40),
      Token: "t".repeat(40),
      Expiration: new Date(Date.now() + 60_000).toISOString(),
    }),
  );
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

function reply(body: string, contentType: string) {
  return Promise.resolve({
    response: { statusCode: 200, headers: { "content-type": contentType }, body: Readable.from([body]) },
  });
}

function mockAwsEndpoints(d: EcsScannerDeployment, image: { index: string; manifest: string }) {
  const identity = {
    Account: ACCOUNT,
    Arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${role}/${taskId}`,
    UserId: `${roleId}:${taskId}`,
  };
  const task = {
    taskArn,
    clusterArn: d.clusterArn,
    taskDefinitionArn: d.taskDefinitionArn,
    launchType: "FARGATE",
    desiredStatus: "RUNNING",
    lastStatus: "RUNNING",
    overrides: { containerOverrides: [{ name: d.workload, command: [] as string[] }] },
    containers: [{ name: d.workload, lastStatus: "RUNNING", imageDigest: image.manifest }],
  };
  const definition = {
    taskDefinitionArn: d.taskDefinitionArn,
    status: "ACTIVE",
    taskRoleArn: d.taskRoleArn,
    networkMode: "awsvpc",
    requiresCompatibilities: ["FARGATE"],
    runtimePlatform: { operatingSystemFamily: "LINUX", cpuArchitecture: "X86_64" },
    containerDefinitions: [{ name: d.workload, image: `example.invalid/wardensec@${image.index}` }],
  };
  const tasks = { tasks: [task], failures: [] as { arn: string; reason: string }[] };
  aws.mockImplementation((request) => {
    switch (request.headers["x-amz-target"]?.split(".").at(-1)) {
      case "DescribeTasks":
        return reply(JSON.stringify(tasks), "application/x-amz-json-1.1");
      case "DescribeTaskDefinition":
        return reply(JSON.stringify({ taskDefinition: definition }), "application/x-amz-json-1.1");
      default:
        if (!String(request.body).includes("Action=GetCallerIdentity")) throw new Error("unexpected AWS request");
        return reply(
          "<GetCallerIdentityResponse><GetCallerIdentityResult>" +
            `<Account>${identity.Account}</Account><Arn>${identity.Arn}</Arn><UserId>${identity.UserId}</UserId>` +
            "</GetCallerIdentityResult></GetCallerIdentityResponse>",
          "text/xml",
        );
    }
  });
  return { identity, task, definition, tasks };
}

async function estate({ storeIndex = true } = {}) {
  const r = release();
  const bucket = new Bucket();
  const chain = stock(bucket, r, [indexText({ serial: 1, releases: [r] })]);
  if (storeIndex) {
    const loaded = await loadRelease(bucket, {
      release_sha256: r.sha,
      index_chain: chain,
      builtInRoot: BUILT_IN,
      allowTestRoots: true,
      now: null,
      allowCandidate: false,
    });
    if (!loaded.ok) throw new Error(loaded.detail);
  }

  const ledger = new ElectedLedger(ACCOUNT, "abcdefgh");
  ledger.genesis([newKey(keeperId(1))], undefined, {
    install: {
      signing_rp_id: RP_ID,
      signing_origin: ORIGIN,
      console_origin: "https://console.wd.example.test",
      authority_bucket: ledger.bucket,
      release: {
        version: r.m.release.slice(1),
        release_sha256: r.sha,
        kernel_sha256: r.m.files["authority-kernel.js"]?.sha256 ?? "",
        seq: r.m.seq,
      },
      params: [],
      accepted_gaps: [],
    },
  });
  const state = fold(ledger.input({ sts_account_id: ACCOUNT }), ledger.now());
  expect(state.status).toBe("folded");
  const template = fullEnv();
  const values = {
    context: { ...template.context, hosting: "ecs" as const },
    outputs: {
      base: { ...template.outputs.base, ReleaseBucketName: `wardensec-release-${ACCOUNT}-${ledger.instance}` },
      hub: { ...template.outputs.hub, AuthorityBucketName: ledger.bucket },
    },
    estate: { "authority.watchAccounts": { ok: true as const, value: [ACCOUNT] } },
  };
  const docs = ecsScannerBootDocs(values);
  if (!docs.ok) throw new Error(docs.reasons.join(", "));

  const full = JSON.parse(docs.full);
  expect(full).toMatchObject({
    format: "wardensec-ecs-scanner-v1",
    profile: "full",
    wiring: {
      kubernetes: { enabled: false, eks_audit: { enabled: false } },
      authority: { generation: 1, layout: "elected-v1", reader: 1 },
    },
  });
  for (const profile of [full, JSON.parse(docs.log)]) {
    for (const field of ["identity", "namespace", "admission", "secret", "console"])
      expect(profile.wiring).not.toHaveProperty(field);
  }
  const boot = {
    full: { sha256: sha256Hex(docs.full), versionId: "3/full+=" },
    log: { sha256: sha256Hex(docs.log), versionId: "3/log+=" },
  };
  const keyFor = (profile: "full" | "log") =>
    `ecs-scanner-boot/v1/g${ledger.generation}/g2/${r.sha}/${profile}/${boot[profile].sha256}.json`;
  const objects = new Map([
    [keyFor("full"), { bytes: Buffer.from(docs.full), versionId: boot.full.versionId }],
    [keyFor("log"), { bytes: Buffer.from(docs.log), versionId: boot.log.versionId }],
  ]);
  const deployment: EcsScannerDeployment = {
    runtime: "ecs",
    workload: "wardensec",
    account: ACCOUNT,
    region: REGION,
    installId: ledger.instance,
    generation: 2,
    authorityGeneration: ledger.generation,
    authorityLayout: "elected-v1",
    authorityReader: 1,
    genesisSha256: ledger.genesisHash ?? "",
    releaseSha256: r.sha,
    clusterArn: `${ecs}:cluster/${name}`,
    taskDefinitionArn: `${ecs}:task-definition/${name}-wardensec:3`,
    taskRoleArn: `arn:aws:iam::${ACCOUNT}:role/${role}`,
    taskRoleId: roleId,
    boot,
    watchedClusters: [],
  };
  const awsReplies = mockAwsEndpoints(deployment, {
    index: r.m.image.index,
    manifest: r.m.image.platforms["linux/amd64"].manifest,
  });
  const readBootObject = vi.fn<EcsScannerInstallation["readBootObject"]>(({ key, versionId }) => {
    const object = objects.get(key);
    return Promise.resolve(object === undefined || object.versionId !== versionId ? null : object);
  });
  const readInstallation = vi.fn(
    async (): Promise<EcsScannerInstallation | null> => ({
      deployment,
      fold: state,
      values,
      releaseStore: bucket,
      readBootObject,
    }),
  );
  return { bucket, boot, keyFor, deployment, objects, readBootObject, readInstallation, awsReplies };
}

function entry() {
  const stderr = vi.fn();
  const openLedger = vi.fn();
  const run = vi.fn<CommandHandler>().mockResolvedValue({ kind: "exit", code: 0 });
  const deps = {
    env: {
      AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/scanner-test",
      WARDEN_TASK_ARN: `${ecs}:task/untrusted/${"b".repeat(32)}`,
      ECS_CONTAINER_METADATA_URI_V4: "http://unused.invalid",
      WARDEN_CONFIG: "/untrusted/config.yaml",
      WARDEN_RELEASE_SHA256: "b".repeat(64),
      WARDEN_INSTALL_GENERATION: "99",
    },
    stderr,
    commands: { ...COMMANDS, run },
    license: { source: ledgerLicenseSource({ env: {}, log: silentLog, open: openLedger }) },
    log: silentLog,
  };
  return { deps, stderr, run, openLedger };
}

describe("deployed ECS scanner startup", () => {
  it.each([[], ["run"]])(
    "refuses %j before licence or mount reads when the installed producer is absent",
    async (...args) => {
      const h = entry();
      expect(await dispatch(args, h.deps)).toBe(ExitCode.CONFIG_INVALID);
      expect(h.stderr).toHaveBeenCalledExactlyOnceWith(
        "warden: ECS scanner: the active scanner deployment could not be read from the installation\n",
      );
      expect(h.openLedger).not.toHaveBeenCalled();
      expect(h.run).not.toHaveBeenCalled();
      expect(credentialFetch).not.toHaveBeenCalled();
      expect(aws).not.toHaveBeenCalled();
    },
  );

  it("reads the adopted signed release and both derived configs, verifies the task and stops at the writer fence", async () => {
    const h = entry();
    const ecsScanner = await estate();
    vi.stubEnv("AWS_ENDPOINT_URL", "http://untrusted.invalid");
    vi.stubEnv("AWS_ENDPOINT_URL_STS", "http://untrusted.invalid");
    vi.stubEnv("AWS_ENDPOINT_URL_ECS", "http://untrusted.invalid");
    expect(await dispatch([], { ...h.deps, readEcsScannerInstallation: ecsScanner.readInstallation })).toBe(
      ExitCode.CONFIG_INVALID,
    );
    expect(ecsScanner.readBootObject.mock.calls).toEqual(
      (["full", "log"] as const).map((profile) => [
        {
          bucket: `wardensec-release-${ACCOUNT}-abcdefgh`,
          expectedBucketOwner: ACCOUNT,
          key: ecsScanner.keyFor(profile),
          versionId: ecsScanner.boot[profile].versionId,
          maxBytes: 64 * 1024,
        },
      ]),
    );
    expect(credentialFetch).toHaveBeenCalledExactlyOnceWith(
      "http://169.254.170.2/v2/credentials/scanner-test",
      expect.objectContaining({ redirect: "error" }),
    );
    const [sts, describe, revision] = aws.mock.calls.map(([request]) => request);
    expect(sts?.hostname).toBe(`sts.${REGION}.amazonaws.com`);
    expect(sts?.body).toContain("Action=GetCallerIdentity");
    expect(describe?.hostname).toBe(`ecs.${REGION}.amazonaws.com`);
    expect(JSON.parse(String(describe?.body))).toEqual({ cluster: ecsScanner.deployment.clusterArn, tasks: [taskArn] });
    expect(revision?.hostname).toBe(`ecs.${REGION}.amazonaws.com`);
    expect(JSON.parse(String(revision?.body))).toEqual({ taskDefinition: ecsScanner.deployment.taskDefinitionArn });
    for (const [request] of aws.mock.calls) {
      expect(request.protocol).toBe("https:");
      expect(request.headers.authorization).toContain(`Credential=${accessKey}/`);
    }
    expect(h.openLedger).not.toHaveBeenCalled();
    expect(h.run).not.toHaveBeenCalled();
    expect(h.stderr.mock.calls.flat()).toEqual([
      "warden: ECS scanner Kubernetes coverage unavailable (no watched cluster enrolled)\n",
      "warden: ECS scanner: verified startup requires a generation-bound writer fence before scanner secrets or cadence can be opened\n",
    ]);
    expect(ecsScanner.bucket.puts).toEqual(["index/00000001.sigs", "index/00000001.txt"]);
  });

  it.each([true, false])(
    "waits only a bounded time for its task to become running (transition: %s)",
    async (starts) => {
      const h = entry();
      const ecsScanner = await estate();
      ecsScanner.awsReplies.task.lastStatus = "ACTIVATING";
      const sleep = vi.spyOn(systemClock, "sleep").mockImplementation(() => {
        if (starts) ecsScanner.awsReplies.task.lastStatus = "RUNNING";
        return Promise.resolve();
      });
      expect(await dispatch(["run"], { ...h.deps, readEcsScannerInstallation: ecsScanner.readInstallation })).toBe(
        ExitCode.CONFIG_INVALID,
      );
      expect(sleep).toHaveBeenCalledTimes(starts ? 1 : 4);
      expect(h.stderr).toHaveBeenCalledWith(
        expect.stringContaining(starts ? "generation-bound writer fence" : "could not be verified"),
      );
      expect(h.run).not.toHaveBeenCalled();
    },
  );

  it("accepts the version spelling used by an effective release.adopt", async () => {
    const h = entry();
    const ecsScanner = await estate();
    const original = await ecsScanner.readInstallation();
    if (original?.fold.trust.adopted == null) throw new Error("missing fixture");
    const { fold } = original;
    const adopted = original.fold.trust.adopted;
    ecsScanner.readInstallation.mockResolvedValue({
      ...original,
      fold: { ...fold, trust: { ...fold.trust, adopted: { ...adopted, version: `v${adopted.version}` } } },
    });
    expect(await dispatch([], { ...h.deps, readEcsScannerInstallation: ecsScanner.readInstallation })).toBe(
      ExitCode.CONFIG_INVALID,
    );
    expect(aws).toHaveBeenCalledTimes(3);
    expect(h.stderr).toHaveBeenCalledWith(expect.stringContaining("generation-bound writer fence"));
  });

  it.each([
    ["workload generation", { generation: 1 }],
    ["authority generation", { authorityGeneration: 2 }],
    ["authority layout", { authorityLayout: "fixed" }],
    ["authority reader floor", { authorityReader: 2 }],
    ["account", { account: "111122223333" }],
    ["genesis", { genesisSha256: "c".repeat(64) }],
    ["effective release", { releaseSha256: "d".repeat(64) }],
  ] as const)("refuses an incorrect %s before either config or credentials", async (_description, changes) => {
    const h = entry();
    const ecsScanner = await estate();
    const original = await ecsScanner.readInstallation();
    if (original === null) throw new Error("missing fixture");
    ecsScanner.readInstallation.mockResolvedValue({
      ...original,
      deployment: { ...original.deployment, ...changes } as EcsScannerDeployment,
    });
    expect(await dispatch(["run"], { ...h.deps, readEcsScannerInstallation: ecsScanner.readInstallation })).toBe(
      ExitCode.CONFIG_INVALID,
    );
    expect(h.stderr).toHaveBeenCalledWith(expect.stringContaining("differs from the active installation"));
    expect(ecsScanner.readBootObject).not.toHaveBeenCalled();
    expect(credentialFetch).not.toHaveBeenCalled();
  });

  it("requires the gate's installed index even with a correctly signed stocked release", async () => {
    const h = entry();
    const ecsScanner = await estate({ storeIndex: false });
    expect(await dispatch([], { ...h.deps, readEcsScannerInstallation: ecsScanner.readInstallation })).toBe(
      ExitCode.CONFIG_INVALID,
    );
    expect(h.stderr).toHaveBeenCalledWith(expect.stringContaining("release could not be verified"));
    expect(ecsScanner.readBootObject).not.toHaveBeenCalled();
    expect(credentialFetch).not.toHaveBeenCalled();
    expect(ecsScanner.bucket.puts).toEqual([]);
  });

  it("refuses altered signed release bytes before config or task identity", async () => {
    const h = entry();
    const ecsScanner = await estate();
    ecsScanner.bucket.objects.set(`sha256/${ecsScanner.deployment.releaseSha256}`, Buffer.from("altered release"));
    expect(await dispatch([], { ...h.deps, readEcsScannerInstallation: ecsScanner.readInstallation })).toBe(
      ExitCode.CONFIG_INVALID,
    );
    expect(h.stderr).toHaveBeenCalledWith(expect.stringContaining("release could not be verified"));
    expect(ecsScanner.readBootObject).not.toHaveBeenCalled();
    expect(credentialFetch).not.toHaveBeenCalled();
  });

  it("refuses enrollment until a Kubernetes sensor adapter exists", async () => {
    const h = entry();
    const ecsScanner = await estate();
    const original = await ecsScanner.readInstallation();
    if (original === null) throw new Error("missing fixture");
    ecsScanner.readInstallation.mockResolvedValue({
      ...original,
      deployment: { ...original.deployment, watchedClusters: ["enrolled-cluster"] },
    });
    expect(await dispatch([], { ...h.deps, readEcsScannerInstallation: ecsScanner.readInstallation })).toBe(
      ExitCode.CONFIG_INVALID,
    );
    expect(h.stderr).toHaveBeenCalledWith(expect.stringContaining("enrolled Kubernetes sensors require"));
    expect(credentialFetch).not.toHaveBeenCalled();
  });

  it("requires the applied digest to match both gate derivation and bytes fetched by digest", async () => {
    const h = entry();
    const ecsScanner = await estate();
    const original = await ecsScanner.readInstallation();
    if (original === null) throw new Error("missing fixture");
    const replacement = Buffer.from("{}");
    const replacementDigest = sha256Hex(replacement);
    ecsScanner.readInstallation.mockResolvedValue({
      ...original,
      deployment: {
        ...original.deployment,
        boot: { ...ecsScanner.boot, full: { ...ecsScanner.boot.full, sha256: replacementDigest } },
      },
    });
    expect(await dispatch([], { ...h.deps, readEcsScannerInstallation: ecsScanner.readInstallation })).toBe(
      ExitCode.CONFIG_INVALID,
    );
    expect(h.stderr).toHaveBeenCalledWith(expect.stringContaining("differs from the installed configuration"));
    expect(ecsScanner.readBootObject).not.toHaveBeenCalled();

    ecsScanner.readInstallation.mockResolvedValue(original);
    ecsScanner.objects.set(ecsScanner.keyFor("full"), {
      bytes: replacement,
      versionId: ecsScanner.boot.full.versionId,
    });
    expect(await dispatch([], { ...h.deps, readEcsScannerInstallation: ecsScanner.readInstallation })).toBe(
      ExitCode.CONFIG_INVALID,
    );
    expect(h.stderr).toHaveBeenCalledWith(expect.stringContaining("or its content address"));
    expect(credentialFetch).not.toHaveBeenCalled();
  });

  it("refuses a foreign release bucket, fixed authority endpoint or EKS context before boot reads", async () => {
    const h = entry();
    const installed = await estate();
    const original = await installed.readInstallation();
    if (original === null) throw new Error("missing fixture");
    const { context, outputs } = original.values;
    for (const values of [
      { context: { ...context, hosting: "eks" as const }, outputs },
      { context, outputs: { ...outputs, base: { ...outputs.base, ReleaseBucketName: "foreign-release" } } },
      {
        context,
        outputs: {
          ...outputs,
          hub: { ...outputs.hub, AuthorityBucketName: `wardensec-authority-${ACCOUNT}-abcdefgh-g01` },
        },
      },
    ]) {
      installed.readInstallation.mockResolvedValue({ ...original, values: { ...original.values, ...values } });
      expect(await dispatch([], { ...h.deps, readEcsScannerInstallation: installed.readInstallation })).toBe(
        ExitCode.CONFIG_INVALID,
      );
    }
    expect(installed.readBootObject).not.toHaveBeenCalled();
    expect(credentialFetch).not.toHaveBeenCalled();
  });

  it("refuses malformed pins and a reply with correct bytes from a different or missing version", async () => {
    const h = entry();
    const installed = await estate();
    const original = await installed.readInstallation();
    if (original === null) throw new Error("missing fixture");
    for (const versionId of ["", "null", " white space "]) {
      const boot = { ...installed.boot, full: { ...installed.boot.full, versionId } };
      installed.readInstallation.mockResolvedValue({ ...original, deployment: { ...original.deployment, boot } });
      expect(await dispatch([], { ...h.deps, readEcsScannerInstallation: installed.readInstallation })).toBe(
        ExitCode.CONFIG_INVALID,
      );
    }
    expect(installed.readBootObject).not.toHaveBeenCalled();

    installed.readInstallation.mockResolvedValue(original);
    const full = installed.objects.get(installed.keyFor("full"));
    if (full === undefined) throw new Error("missing boot fixture");
    for (const versionId of [null, "3/stale+="]) {
      installed.readBootObject.mockResolvedValueOnce({ ...full, versionId });
      expect(await dispatch([], { ...h.deps, readEcsScannerInstallation: installed.readInstallation })).toBe(
        ExitCode.CONFIG_INVALID,
      );
    }
    expect(installed.readBootObject).toHaveBeenCalledTimes(2);
    expect(credentialFetch).not.toHaveBeenCalled();
  });

  it.each([
    [
      "role unique ID",
      1,
      ({ identity }) => {
        identity.UserId = `AROAOTHER:${taskId}`;
      },
    ],
    [
      "foreign account",
      1,
      ({ identity }) => {
        identity.Account = "111122223333";
      },
    ],
    [
      "session lacking an ECS task ID",
      1,
      ({ identity }) => {
        identity.Arn = identity.Arn.replace(taskId, "scanner");
      },
    ],
    [
      "foreign task",
      2,
      ({ task }) => {
        task.taskArn = task.taskArn.replace(taskId, "b".repeat(32));
      },
    ],
    [
      "foreign cluster",
      2,
      ({ task }) => {
        task.clusterArn += "-other";
      },
    ],
    [
      "stale running revision",
      2,
      ({ task }) => {
        task.taskDefinitionArn = task.taskDefinitionArn.replace(/:3$/, ":2");
      },
    ],
    [
      "stopped task",
      2,
      ({ task }) => {
        task.desiredStatus = "STOPPED";
      },
    ],
    [
      "command override",
      2,
      ({ task }) => {
        task.overrides.containerOverrides[0]?.command.push("other");
      },
    ],
    [
      "task read failure",
      2,
      ({ tasks }) => {
        tasks.failures.push({ arn: taskArn, reason: "MISSING" });
      },
    ],
    [
      "definition role",
      3,
      ({ definition }) => {
        definition.taskRoleArn += "-other";
      },
    ],
    [
      "inactive definition",
      3,
      ({ definition }) => {
        definition.status = "INACTIVE";
      },
    ],
    [
      "foreign definition",
      3,
      ({ definition }) => {
        definition.taskDefinitionArn += "0";
      },
    ],
    [
      "wrong architecture",
      3,
      ({ definition }) => {
        definition.runtimePlatform.cpuArchitecture = "ARM64";
      },
    ],
    [
      "unpinned definition image",
      3,
      ({ definition }) => {
        definition.containerDefinitions[0] = { name: "wardensec", image: "example.invalid/wardensec:latest" };
      },
    ],
    [
      "running image",
      3,
      ({ task }) => {
        task.containers[0] = { name: "wardensec", lastStatus: "RUNNING", imageDigest: `sha256:${"c".repeat(64)}` };
      },
    ],
  ] satisfies [string, number, (r: ReturnType<typeof mockAwsEndpoints>) => void][])(
    "refuses an unproven %s despite trusted config",
    async (_description, calls, change) => {
      const h = entry();
      const ecsScanner = await estate();
      change(ecsScanner.awsReplies);
      expect(await dispatch([], { ...h.deps, readEcsScannerInstallation: ecsScanner.readInstallation })).toBe(
        ExitCode.CONFIG_INVALID,
      );
      expect(aws).toHaveBeenCalledTimes(calls);
      expect(h.stderr).toHaveBeenCalledExactlyOnceWith(
        "warden: ECS scanner: the task revision, release image or scanner role session could not be verified\n",
      );
      expect(h.run).not.toHaveBeenCalled();
    },
  );

  it("never falls back to ambient credentials or a task-supplied credential host", async () => {
    const h = entry();
    const installed = await estate();
    const env = {
      ...h.deps.env,
      AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "//untrusted.invalid/credentials",
      AWS_CONTAINER_CREDENTIALS_FULL_URI: "http://untrusted.invalid/credentials",
    };
    expect(await dispatch([], { ...h.deps, env, readEcsScannerInstallation: installed.readInstallation })).toBe(
      ExitCode.CONFIG_INVALID,
    );
    expect(h.stderr).toHaveBeenCalledWith(expect.stringContaining("scanner role session could not be verified"));
    expect(credentialFetch).not.toHaveBeenCalled();
    expect(aws).not.toHaveBeenCalled();
  });

  it("keeps the EKS namespace assertion and refuses a mounted ECS config even with the expected namespace", async () => {
    const h = entry();
    const paths = makeEstate({ config: `${MINIMAL_CONFIG_YAML}identity:\n  mode: ecs-task-role\n` });
    const open = vi.fn();
    const silent = {
      ...h.deps,
      env: {},
      paths,
      license: { source: ledgerLicenseSource({ env: {}, paths, log: silentLog, open }) },
    };
    expect(await dispatch(["run"], silent)).toBe(ExitCode.CONFIG_INVALID);
    expect(open).not.toHaveBeenCalled();
    expect(h.run).not.toHaveBeenCalled();
    const eks = { ...silent, license: {}, paths: makeEstate() };
    expect(await dispatch(["run"], { ...eks, paths: { ...eks.paths, namespaceFile: "/missing/namespace" } })).toBe(
      ExitCode.CONFIG_INVALID,
    );
    expect(h.run).not.toHaveBeenCalled();
    expect(await dispatch(["run"], eks)).toBe(ExitCode.OK);
    expect(h.run).toHaveBeenCalledOnce();
  });
});
