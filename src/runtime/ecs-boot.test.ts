import { createHash } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { AccountClient, ListRegionsCommand } from "@aws-sdk/client-account";
import { EKSClient, ListClustersCommand } from "@aws-sdk/client-eks";
import { OrganizationsClient } from "@aws-sdk/client-organizations";
import { GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it, vi } from "vitest";
import { testCommands } from "../cli/__fixtures__/table.js";
import { dispatch } from "../cli/dispatch.js";
import { egressCommandWith } from "../cli/egress.js";
import { ECS_START_WORDS } from "../cli/words.js";
import { FakeS3 } from "../lane/__fixtures__/fake-s3.js";
import { s3LeaseKey } from "../lane/s3-lease.js";
import { ACCOUNT, HMAC_KEY_B64, MINIMAL_CONFIG_YAML } from "../model/__fixtures__/samples.js";
import { ExitCode } from "../model/exit.js";
import { type LogTarget, obsLog } from "../obs/log.js";
import { idleBaseline, testStages } from "../run/__fixtures__/stages.js";
import { VirtualClock } from "../run/__fixtures__/virtual-clock.js";
import { makeRunCommand, type RunResult, runLifecycle } from "../run/lifecycle.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { ECS_BOOT_ENV, ECS_SCANNER_SECRET_ENV, type EcsBootPorts, startOnEcs } from "./ecs-boot.js";
import { ECS_EGRESS_CONFIG_PATH, ECS_EMBERS_SECRET_ENV, ECS_PUSH_STAGED_ENV } from "./ecs-paths.js";

// Model the ECS image's Node permission boundary, which rejects this read before checking existence.
vi.mock("node:fs", async (original) => {
  const fs = await original<typeof import("node:fs")>();
  return {
    ...fs,
    readFileSync: vi.fn((...args: Parameters<typeof fs.readFileSync>) => {
      if (String(args[0]) === "/var/run/secrets/kubernetes.io/serviceaccount/token") {
        throw Object.assign(new Error("filesystem permission denied"), { code: "ERR_ACCESS_DENIED" });
      }
      return fs.readFileSync(...args);
    }),
  };
});

// The ECS start: on Fargate it fetches the config objects the install service pinned (key, exact S3 version, sha256),
// refuses any other version or content, writes them and the scanner secret (0400) to the task's private disk, takes
// the secret out of the environment, and hands the ordinary entry points what a pod would have had mounted. Anywhere
// else it reads and writes nothing.

const INSTALL = "abcdefgh";
const REGION = "us-east-1";
const TASK_ID = "0123456789abcdef0123456789abcdef";
const CLUSTER = `arn:aws:ecs:${REGION}:${ACCOUNT}:cluster/wardensec`;
const RELEASE = `wardensec-release-${ACCOUNT}-${INSTALL}`;
const STATE = `wardensec-state-${ACCOUNT}-${INSTALL}`;
const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");

const CONFIG = Buffer.from(MINIMAL_CONFIG_YAML.replace("abcdefgh", INSTALL));
const LOG_CONFIG = Buffer.from(`${MINIMAL_CONFIG_YAML}scan:\n  profile: log\n`);
const EGRESS = Buffer.from('{"v":1}\n');
const SECRET = { fingerprint_hmac_key: HMAC_KEY_B64, external_id: "6f1c2b3a-4d5e-4f60-8a9b-0c1d2e3f4a5b" };

const pin = (b: Buffer, version: string) => ({ key: `gate/runtime/${sha(b)}`, version, sha256: sha(b) });

function world(o: { pins?: Record<string, unknown>; secret?: string | null; env?: NodeJS.ProcessEnv } = {}) {
  const clock = { now: Date.UTC(2026, 10, 19, 12) };
  const s3 = new FakeS3(clock);
  for (const [b, v] of [
    [CONFIG, "cfg-v1"],
    [LOG_CONFIG, "log-v1"],
    [EGRESS, "egr-v1"],
    [Buffer.from("[]"), "snapshot-v1"],
    [Buffer.from("owner@example.com"), "founder-v1"],
  ] as const) {
    s3.versions.set(`${RELEASE}/gate/runtime/${sha(b)}`, new Map([[v, b]]));
  }
  const root = join(makeTempDir("wd-ecs-boot-"), "boot");
  const env: NodeJS.ProcessEnv = {
    WARDEN_RUNTIME: "ecs",
    WARDEN_INSTALL_PARAMS: JSON.stringify(pin(Buffer.from("[]"), "snapshot-v1")),
    WARDEN_INSTALL_ID: INSTALL,
    AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/abc-123",
    ECS_CONTAINER_METADATA_URI_V4: "http://169.254.170.2/v4/abc-123",
    AWS_EXECUTION_ENV: "AWS_ECS_FARGATE",
    [ECS_BOOT_ENV]: JSON.stringify(o.pins ?? { config: pin(CONFIG, "cfg-v1"), log_config: pin(LOG_CONFIG, "log-v1") }),
    ...(o.secret === null ? {} : { [ECS_SCANNER_SECRET_ENV]: o.secret ?? JSON.stringify(SECRET) }),
    ...(o.pins === undefined
      ? { [ECS_PUSH_STAGED_ENV]: JSON.stringify({ notify_address: "", webhook_signing_key: "" }) }
      : {}),
    ...o.env,
  };
  const metadata = vi.fn((url: string): Promise<unknown> => {
    expect(url).toBe("http://169.254.170.2/v4/abc-123/task");
    return Promise.resolve({
      Cluster: CLUSTER,
      TaskARN: `arn:aws:ecs:${REGION}:${ACCOUNT}:task/wardensec/${TASK_ID}`,
      LaunchType: "FARGATE",
    });
  });
  let suffixes = 0;
  const deadline = vi.fn();
  const exit = vi.fn();
  const stderr = vi.fn();
  const ports: Partial<EcsBootPorts> = {
    root,
    metadata,
    s3: () => s3,
    clock: () => clock.now,
    suffix: () => `0000bee${suffixes++}`,
    deadline,
    exit,
    stderr,
  };
  return { clock, s3, root, env, ports, metadata, deadline, exit, stderr };
}

describe("an EKS start", () => {
  it("reads and writes nothing and leaves the environment exactly as it was", async () => {
    const touched = vi.fn(() => {
      throw new Error("an EKS start touched an ECS port");
    });
    const ports: Partial<EcsBootPorts> = {
      root: join(makeTempDir("wd-ecs-boot-"), "boot"),
      metadata: touched,
      s3: touched,
      clock: touched,
      suffix: touched,
      deadline: touched,
      exit: touched,
      stderr: touched,
    };
    // A pod as the chart starts it, and the same pod carrying every ECS hint but WARDEN_RUNTIME.
    const pod: NodeJS.ProcessEnv = {
      AWS_CONTAINER_CREDENTIALS_FULL_URI: "http://169.254.170.23/v1/credentials",
      AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE:
        "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token",
      WARDEN_CONFIG: "/etc/wardensec/config.yaml",
      WARDEN_LOG_CONFIG: "/etc/wardensec-log/config.yaml",
      KUBERNETES_SERVICE_HOST: "10.100.0.1",
    };
    const hinted: NodeJS.ProcessEnv = {
      ...pod,
      AWS_EXECUTION_ENV: "AWS_ECS_FARGATE",
      ECS_CONTAINER_METADATA_URI_V4: "http://169.254.170.2/v4/x",
      [ECS_SCANNER_SECRET_ENV]: "{}",
      [ECS_BOOT_ENV]: "{}",
    };
    for (const env of [pod, hinted, { ...pod, WARDEN_RUNTIME: "eks" }]) {
      for (const argv of [[], ["lane"], ["console"], ["egress"]]) {
        const before = structuredClone(env);
        expect(await startOnEcs(argv, env, ports)).toEqual({ ok: true, started: null });
        expect(env).toEqual(before);
      }
    }
    expect(touched).not.toHaveBeenCalled();
    expect(existsSync(ports.root as string)).toBe(false);
  });
});

describe("the ECS start", () => {
  it.each(["AWS_REGION", "AWS_DEFAULT_REGION"])("preserves a configured %s", async (name) => {
    const w = world({ env: { [name]: "us-west-2" } });
    expect(await startOnEcs([], w.env, w.ports)).toMatchObject({ ok: true });
    expect(w.env[name]).toBe("us-west-2");
    if (name === "AWS_DEFAULT_REGION") expect(w.env.AWS_REGION).toBeUndefined();
  });

  it("moves the decoy registry into the scanner's private files and refuses it on the lane", async () => {
    const raw = '{"v":1,"embers":[]}';
    const scan = world({ env: { [ECS_EMBERS_SECRET_ENV]: raw } });
    expect(await startOnEcs([], scan.env, scan.ports)).toMatchObject({ ok: true });
    expect(scan.env).not.toHaveProperty(ECS_EMBERS_SECRET_ENV);
    const path = join(scan.env.WARDEN_EMBERS_DIR ?? "", "embers.json");
    expect(readFileSync(path, "utf8")).toBe(raw);
    expect(statSync(path).mode & 0o777).toBe(0o400);
    const lane = world({ env: { [ECS_EMBERS_SECRET_ENV]: raw } });
    expect(await startOnEcs(["lane"], lane.env, lane.ports)).toMatchObject({ ok: false });
    expect(lane.env).not.toHaveProperty(ECS_EMBERS_SECRET_ENV);
    expect(existsSync(lane.root)).toBe(false);
  });

  it("isolates both staged fields in the scanner's private directory and refreshes them at the next boot", async () => {
    for (const suffix of ["one", "two", ""]) {
      const push = {
        notify_address: suffix ? `https://send.example.test/${suffix}` : "",
        webhook_signing_key: suffix.repeat(16),
      };
      const w = world({
        env: { [ECS_PUSH_STAGED_ENV]: JSON.stringify(push), WARDEN_PUSH_STAGED_DIR: "/tmp/elsewhere" },
      });
      expect((await startOnEcs([], w.env, w.ports)).ok).toBe(true);
      expect(w.env[ECS_PUSH_STAGED_ENV]).toBeUndefined();
      expect(w.env.WARDEN_PUSH_STAGED_DIR).toBe(join(w.root, "push"));
      expect(statSync(join(w.root, "push")).mode & 0o777).toBe(0o700);
      for (const [name, value] of Object.entries(push)) {
        const path = join(w.root, "push", name);
        expect(readFileSync(path, "utf8")).toBe(value);
        expect(statSync(path).mode & 0o777).toBe(0o400);
        expect(existsSync(join(w.root, "secrets", name))).toBe(false);
      }
    }
  });

  it("writes the pinned objects and the secret, points the entry at them, and arms the one-hour limit", async () => {
    const w = world();
    const r = await startOnEcs([], w.env, w.ports);
    if (!r.ok || r.started === null) throw new Error("not started");
    expect(r.started.workload).toBe("scanner");
    expect(r.started.task).toEqual({
      clusterArn: CLUSTER,
      taskArn: `arn:aws:ecs:${REGION}:${ACCOUNT}:task/wardensec/${TASK_ID}`,
      taskId: TASK_ID,
      account: ACCOUNT,
      region: REGION,
    });
    // Exact versions from the install's own release bucket.
    expect(w.s3.reads).toEqual([
      { bucket: RELEASE, key: `gate/runtime/${sha(CONFIG)}`, versionId: "cfg-v1" },
      { bucket: RELEASE, key: `gate/runtime/${sha(LOG_CONFIG)}`, versionId: "log-v1" },
    ]);
    expect(w.env.WARDEN_CONFIG).toBe(join(w.root, "config/config.yaml"));
    expect(w.env.WARDEN_LOG_CONFIG).toBe(join(w.root, "log-config/config.yaml"));
    expect(w.env.WARDEN_SECRETS_DIR).toBe(join(w.root, "secrets"));
    expect(w.env[ECS_SCANNER_SECRET_ENV]).toBeUndefined();
    expect(w.env.WARDEN_RUNTIME).toBe("ecs");
    expect(readFileSync(w.env.WARDEN_CONFIG as string)).toEqual(CONFIG);
    expect(readFileSync(w.env.WARDEN_LOG_CONFIG as string)).toEqual(LOG_CONFIG);
    for (const [k, v] of Object.entries(SECRET)) {
      const f = join(w.root, "secrets", k);
      expect(readFileSync(f, "utf8")).toBe(v);
      expect(statSync(f).mode & 0o777).toBe(0o400);
    }
    expect(statSync(w.env.WARDEN_CONFIG as string).mode & 0o777).toBe(0o400);
    expect(statSync(join(w.root, "secrets")).mode & 0o777).toBe(0o700);
    expect(w.deadline).toHaveBeenCalledWith(3600_000, expect.any(Function));
    // At the limit: one line, and the process exits as a failed run.
    w.deadline.mock.calls[0]?.[1]();
    expect(w.stderr).toHaveBeenCalledWith(ECS_START_WORDS.deadline);
    expect(w.exit).toHaveBeenCalledWith(ExitCode.FAILED);
  });

  it.each([
    undefined,
    "[]",
    JSON.stringify({ key: "other", version: "v1", sha256: "a".repeat(64) }),
    JSON.stringify(pin(Buffer.from("changed snapshot"), "snapshot-v1")),
  ])("refuses an absent, inline, foreign or unreadable console snapshot before writing files", async (reference) => {
    const w = world({
      pins: { config: pin(CONFIG, "cfg-v1") },
      secret: null,
      env: { WARDEN_INSTALL_PARAMS: reference },
    });
    const result = await startOnEcs(["console"], w.env, w.ports);
    expect(result.ok).toBe(false);
    expect(existsSync(w.root)).toBe(false);
  });

  it("gives the lane its config and secret, the console its config, the egress proxy its allowlist", async () => {
    const lane = world({ pins: { config: pin(CONFIG, "cfg-v1") } });
    const l = await startOnEcs(["lane"], lane.env, lane.ports);
    expect(l.ok && l.started?.workload).toBe("lane");
    expect(l.ok && l.started?.runLease).toBeNull();
    expect(lane.env.WARDEN_LOG_CONFIG).toBeUndefined();
    expect(lane.env.WARDEN_SECRETS_DIR).toBe(join(lane.root, "secrets"));
    expect(lane.deadline).not.toHaveBeenCalled();

    const con = world({
      pins: { config: pin(CONFIG, "cfg-v1") },
      secret: null,
      env: { WARDEN_FOUNDER_EMAIL: JSON.stringify(pin(Buffer.from("owner@example.com"), "founder-v1")) },
    });
    const c = await startOnEcs(["console"], con.env, con.ports);
    expect(c.ok && c.started?.workload).toBe("console");
    expect(con.env.WARDEN_INSTALL_PARAMS).toBe("[]");
    expect(con.env.WARDEN_FOUNDER_EMAIL).toBe("owner@example.com");
    expect(con.env.WARDEN_SECRETS_DIR).toBeUndefined();
    expect(existsSync(join(con.root, "secrets"))).toBe(false);

    const egr = world({ pins: { egress: pin(EGRESS, "egr-v1") }, secret: null });
    const e = await startOnEcs(["egress"], egr.env, egr.ports);
    expect(e.ok && e.started?.workload).toBe("egress");
    expect(readFileSync(join(egr.root, "egress/egress.json"))).toEqual(EGRESS);
    expect(egr.env.WARDEN_CONFIG).toBeUndefined();
  });

  const refusals: [string, Parameters<typeof world>[0], string[], keyof typeof ECS_START_WORDS.why][] = [
    ["another S3 version", {}, [], "object"],
    ["other bytes", {}, [], "object"],
    [
      "a key that is not gate/runtime/<sha256>",
      { pins: { config: { ...pin(CONFIG, "cfg-v1"), key: "x" } } },
      [],
      "pins",
    ],
    ["no config pinned", { pins: { log_config: pin(LOG_CONFIG, "log-v1") } }, [], "pins"],
    [
      "an object this task must not have",
      { pins: { config: pin(CONFIG, "cfg-v1"), egress: pin(EGRESS, "egr-v1") } },
      [],
      "pins",
    ],
    ["no list at all", { env: { [ECS_BOOT_ENV]: undefined } }, [], "pins"],
    ["no install id", { env: { WARDEN_INSTALL_ID: undefined } }, [], "pins"],
    ["no scanner secret", { secret: null }, [], "secret"],
    ["a secret that is not a flat object", { secret: '{"a":{"b":1}}' }, [], "secret"],
    ["a secret on the console", { pins: { config: pin(CONFIG, "cfg-v1") } }, ["console"], "secret"],
    [
      "Pod Identity credentials",
      {
        env: {
          AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: undefined,
          AWS_CONTAINER_CREDENTIALS_FULL_URI: "http://169.254.170.23/v1/credentials",
        },
      },
      [],
      "identity",
    ],
    [
      "a metadata endpoint elsewhere",
      { env: { ECS_CONTAINER_METADATA_URI_V4: "http://10.0.0.1/v4/abc" } },
      [],
      "metadata",
    ],
    ["a command that is no ECS task", {}, ["verify"], "workload"],
    ["a missing push injection", { env: { [ECS_PUSH_STAGED_ENV]: undefined } }, [], "secret"],
    ["unexpected staged fields", { env: { [ECS_PUSH_STAGED_ENV]: '{"notify_address":"","other":""}' } }, [], "secret"],
    ...(["lane", "preview", "console", "egress"] as const).map(
      (name) =>
        [
          `push values on ${name}`,
          {
            pins: name === "egress" ? { egress: pin(EGRESS, "egr-v1") } : { config: pin(CONFIG, "cfg-v1") },
            secret: name === "console" || name === "egress" ? null : JSON.stringify(SECRET),
            env: { [ECS_PUSH_STAGED_ENV]: '{"notify_address":"","webhook_signing_key":""}' },
          },
          [name],
          "secret",
        ] as [string, Parameters<typeof world>[0], string[], keyof typeof ECS_START_WORDS.why],
    ),
  ];
  for (const [what, o, argv, why] of refusals) {
    it(`refuses ${what}, writes nothing, and the secret still leaves the environment`, async () => {
      const w = world(o);
      if (what === "another S3 version") w.s3.answerVersion = "cfg-v0";
      if (what === "other bytes")
        w.s3.versions.get(`${RELEASE}/gate/runtime/${sha(CONFIG)}`)?.set("cfg-v1", Buffer.from("other"));
      expect(await startOnEcs(argv, w.env, w.ports)).toEqual({ ok: false, code: ExitCode.CONFIG_INVALID });
      expect(w.stderr).toHaveBeenCalledWith(ECS_START_WORDS.refused(ECS_START_WORDS.why[why]));
      expect(existsSync(w.root)).toBe(false);
      expect(w.env[ECS_SCANNER_SECRET_ENV]).toBeUndefined();
      expect(w.env[ECS_PUSH_STAGED_ENV]).toBeUndefined();
      expect(w.env.WARDEN_CONFIG).toBeUndefined();
    });
  }

  it("refuses task metadata of another cluster or launch type", async () => {
    for (const answer of [
      { Cluster: `arn:aws:ecs:${REGION}:${ACCOUNT}:cluster/other`, LaunchType: "FARGATE" },
      { Cluster: CLUSTER, LaunchType: "EC2" },
    ]) {
      const w = world();
      w.metadata.mockResolvedValueOnce({
        ...answer,
        TaskARN: `arn:aws:ecs:${REGION}:${ACCOUNT}:task/wardensec/${TASK_ID}`,
      });
      expect(await startOnEcs([], w.env, w.ports)).toEqual({ ok: false, code: ExitCode.CONFIG_INVALID });
      expect(w.stderr).toHaveBeenCalledWith(ECS_START_WORDS.refused(ECS_START_WORDS.why.metadata));
    }
  });

  it("refuses a private disk that already holds start files", async () => {
    const w = world();
    expect((await startOnEcs([], w.env, w.ports)).ok).toBe(true);
    const again = world();
    expect(await startOnEcs([], again.env, { ...again.ports, root: w.root })).toEqual({
      ok: false,
      code: ExitCode.CONFIG_INVALID,
    });
    expect(again.stderr).toHaveBeenCalledWith(ECS_START_WORDS.refused(ECS_START_WORDS.why.write));
  });
});

describe("the hand-over to the ordinary entry points", () => {
  const quiet: LogTarget = {
    debug: () => undefined,
    info: () => undefined,
    warn: () => undefined,
    error: () => undefined,
    fatal: () => undefined,
    child: () => quiet,
  };

  it("runs the scanner on the fetched config and secret with no namespace file, one run at a time", async () => {
    const w = world();
    const r = await startOnEcs([], w.env, w.ports);
    if (!r.ok || r.started === null) throw new Error("not started");
    // Under the state prefix of the config's instance, in the state bucket the config names.
    const lease = s3LeaseKey("wardensec", "scanner");
    const seen: { holder: string | null; hmac: string | undefined }[] = [];
    const run = vi.fn(async (ctx: Parameters<Parameters<typeof testCommands>[0]["run"] & object>[0]) => {
      expect(ctx.ecsWriter?.task.taskId).toBe(TASK_ID);
      expect(await ctx.ecsWriter?.stillHeld()).toBe(true);
      seen.push({ holder: w.s3.holderAt(lease), hmac: ctx.config?.secrets?.fingerprint_hmac_key });
      // Another scheduled task starting during this run finds the lease held and stops at once.
      const stderr = vi.fn();
      const other = await dispatch([], {
        commands: testCommands({ run: () => Promise.reject(new Error("a second run started")) }),
        ecs: r.started ?? undefined,
        env: w.env,
        log: obsLog(quiet),
        stderr,
        stdout: () => undefined,
      });
      expect(other).toBe(ExitCode.OK);
      expect(stderr).toHaveBeenCalledWith(ECS_START_WORDS.inProgress);
      return { kind: "exit" as const, code: 0 };
    });
    const code = await dispatch([], {
      commands: testCommands({ run }),
      ecs: r.started,
      env: w.env,
      log: obsLog(quiet),
      stderr: () => undefined,
      stdout: () => undefined,
    });
    expect(code).toBe(ExitCode.OK);
    expect(run).toHaveBeenCalledTimes(1);
    expect(seen).toEqual([{ holder: `${TASK_ID}-0000bee0`, hmac: HMAC_KEY_B64 }]);
    expect(await run.mock.calls[0]?.[0].ecsWriter?.stillHeld()).toBe(false);
    // The finished run gave the lease up.
    expect(new Set(w.s3.writes)).toEqual(new Set([`${STATE}/${lease}`]));
    expect(w.s3.holderAt(lease)).toBeNull();
  });

  it("the real run command loads the pinned log profile on the task's cluster, with no namespace file", async () => {
    const w = world({ env: { WARDEN_LOG_SUSPENDED: "false" } });
    const r = await startOnEcs([], w.env, w.ports);
    if (!r.ok || r.started === null) throw new Error("not started");
    const clock = new VirtualClock(Date.UTC(2026, 10, 19, 12));
    const profiles: unknown[] = [];
    const run = makeRunCommand({
      clock,
      stages: () => ({ stages: testStages(), baseline: idleBaseline }),
      // The scan itself stands in; the configs it is given are the command's own loads.
      lifecycle: (o) => {
        profiles.push(o.config.config.scan?.profile ?? "full");
        return Promise.resolve({
          run_id: "01JABCDEFGHJKMNPQRSTVWXYZ0" as RunResult["run_id"],
          state: "COMPLETE",
          summary: {} as RunResult["summary"],
          artifacts: { self_drift: false, posted: true } as unknown as RunResult["artifacts"],
          steps: [],
        } satisfies RunResult);
      },
      cadenceStore: null,
    });
    const code = await clock.drive(
      dispatch([], {
        commands: testCommands({ run }),
        ecs: r.started,
        env: w.env,
        // No namespace file anywhere: on Fargate there is none.
        paths: { namespaceFile: join(w.root, "absent", "namespace") },
        log: obsLog(quiet),
        stderr: () => undefined,
        stdout: () => undefined,
      }),
    );
    expect(profiles).toEqual(["full", "log"]);
    expect(code).toBe(ExitCode.OK);
  });

  it("reaches real scope for both ECS profiles without reading a Kubernetes token", async () => {
    const sts = mockClient(STSClient);
    const account = mockClient(AccountClient);
    const eks = mockClient(EKSClient);
    const orgs = mockClient(OrganizationsClient);
    orgs.rejects(Object.assign(new Error("not in organization"), { name: "AWSOrganizationsNotInUseException" }));
    sts
      .on(GetCallerIdentityCommand)
      .resolves({ Arn: `arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Hub-ReadOnly/task` });
    account
      .on(ListRegionsCommand)
      .resolves({ Regions: [{ RegionName: REGION, RegionOptStatus: "ENABLED_BY_DEFAULT" }] });
    eks.on(ListClustersCommand).resolves({ clusters: [] });
    const w = world({ env: { WARDEN_LOG_SUSPENDED: "false" } });
    expect(w.env.AWS_REGION).toBeUndefined();
    const r = await startOnEcs([], w.env, w.ports);
    expect(w.env.AWS_REGION).toBe(REGION);
    if (!r.ok || r.started === null) throw new Error("not started");
    const clock = new VirtualClock(Date.UTC(2026, 10, 19, 12));
    const scans: RunResult[] = [];
    const baseline = vi.fn(idleBaseline);
    const run = makeRunCommand({
      clock,
      stages: () => ({ stages: testStages(), baseline, awsTime: null, env: w.env, clock }),
      lifecycle: async (options) => {
        const result = await runLifecycle(options);
        scans.push(result);
        return result;
      },
      cadenceStore: null,
    });
    vi.mocked(readFileSync).mockClear();
    try {
      const code = await clock.drive(
        dispatch([], {
          commands: testCommands({ run }),
          ecs: r.started,
          env: w.env,
          log: obsLog(quiet),
          stderr: () => undefined,
          stdout: () => undefined,
        }),
      );
      expect(scans).toHaveLength(2);
      expect(scans.map((s) => s.summary.failed_step)).toEqual([null, null]);
      expect(baseline).toHaveBeenCalledTimes(2);
      expect(scans.every((s) => s.artifacts.plan?.resident === null)).toBe(true);
      expect(vi.mocked(readFileSync).mock.calls.some(([path]) => String(path).endsWith("/serviceaccount/token"))).toBe(
        false,
      );
      expect(code).toBe(ExitCode.OK);
      expect(w.s3.holderAt(s3LeaseKey("wardensec", "scanner"))).toBeNull();
    } finally {
      sts.restore();
      account.restore();
      eks.restore();
      orgs.restore();
    }
  });

  it("does not start a run whose lease cannot be read", async () => {
    const w = world();
    const r = await startOnEcs([], w.env, w.ports);
    if (!r.ok || r.started === null) throw new Error("not started");
    w.s3.readFails = true;
    const stderr = vi.fn();
    const run = vi.fn();
    const code = await dispatch([], {
      commands: testCommands({ run }),
      ecs: r.started,
      env: w.env,
      log: obsLog(quiet),
      stderr,
      stdout: () => undefined,
    });
    expect(code).toBe(ExitCode.FAILED);
    expect(stderr).toHaveBeenCalledWith(ECS_START_WORDS.leaseUnread);
    expect(run).not.toHaveBeenCalled();
  });

  it("an ECS process that did not go through the start never reaches the run (the refusal stands)", async () => {
    const w = world();
    const run = vi.fn();
    const code = await dispatch([], {
      commands: testCommands({ run }),
      env: w.env,
      log: obsLog(quiet),
      stderr: () => undefined,
      stdout: () => undefined,
    });
    expect(code).toBe(ExitCode.CONFIG_INVALID);
    expect(run).not.toHaveBeenCalled();
  });

  it("the egress proxy reads the allowlist the start wrote", async () => {
    let read = "";
    const p = egressCommandWith({
      read: (path) => {
        read = path;
        throw new Error("stop here");
      },
    })({ command: { name: "egress" }, log: obsLog(quiet), env: { WARDEN_RUNTIME: "ecs" } });
    await expect(p).rejects.toMatchObject({ code: "CONFIG_MISSING" });
    expect(read).toBe(ECS_EGRESS_CONFIG_PATH);
  });
});
