import { createHash } from "node:crypto";
import { readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import type { HubSession } from "../aws/identity.js";
import { testCommands } from "../cli/__fixtures__/table.js";
import { dispatch } from "../cli/dispatch.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig } from "../config/load.js";
import { createObsLogger } from "../log.js";
import {
  CONSOLE_ONLY_CONFIG_YAML,
  MINIMAL_CONFIG_YAML,
  RETIRED_SLACK_BLOCK_YAML,
  suppression,
} from "../model/__fixtures__/samples.js";
import { RETIRED_SLACK_SENTENCE } from "../model/config.js";
import { ConfigInvalidError, SecretMissingError } from "../model/errors.js";
import type { ProbeResult } from "../net/http.js";
import {
  ENDPOINT_HOST,
  isPrivateAddress,
  leftoverPlaceholders,
  makePreflightCommand,
  type PreflightDeps,
  type PreflightReport,
  renderPreflight,
  runPreflight,
} from "./preflight.js";

// Offline: DNS, TCP probes and sts:GetCallerIdentity are the injected seams; the mounts are a
// throwaway estate. Nothing here names a real estate.

const HUB = "123456789012";
const NOW = new Date("2026-09-09T06:00:00Z");
const log = createObsLogger({ level: "silent" });

const NO_PROXY = [
  "169.254.170.23",
  "10.100.0.1",
  ..."access-analyzer,cloudtrail,ec2,eks,events,guardduty,kms,logs,monitoring,rds,secretsmanager,sns,sts"
    .split(",")
    .map((s) => `${s}.us-east-1.amazonaws.com`),
  "s3.us-east-1.amazonaws.com",
  ".s3.us-east-1.amazonaws.com",
].join(",");

const POD_ENV: Readonly<Record<string, string>> = {
  KUBERNETES_SERVICE_HOST: "10.100.0.1",
  KUBERNETES_SERVICE_PORT: "443",
  AWS_REGION: "us-east-1",
  AWS_CONTAINER_CREDENTIAL_FULL_URI: "http://169.254.170.23/v1/credentials",
  HTTPS_PROXY: "http://wardensec-egress.wardensec.svc.cluster.local:3128",
  NO_PROXY,
  WARDEN_IMAGE_DIGEST: `sha256:${"b".repeat(64)}`,
};

const LAPTOP_ENV: Readonly<Record<string, string>> = { AWS_REGION: "us-east-1", AWS_PROFILE: "analyst" };

function hub(overrides: Partial<HubSession> = {}): HubSession {
  return {
    kind: "hub",
    account: HUB,
    partition: "aws",
    arn: `arn:aws:sts::${HUB}:assumed-role/Wardensec-Hub-ReadOnly/eks-reference-wardensec-abc123`,
    role_arn: `arn:aws:iam::${HUB}:role/Wardensec-Hub-ReadOnly`,
    session_name: "eks-reference-wardensec-abc123",
    identity_mode: "pod-identity",
    sts_region: "us-east-1",
    credentials: undefined,
    ...overrides,
  };
}

interface Knobs {
  publicHosts?: string[];
  unreachable?: string[];
  egressConnected?: boolean;
  caller?: PreflightDeps["caller"];
}

function deps(k: Knobs = {}): PreflightDeps & { probes: string[]; resolved: string[] } {
  const probes: string[] = [];
  const resolved: string[] = [];
  return {
    probes,
    resolved,
    resolve: (host) => {
      resolved.push(host);
      if (host === "nx.us-east-1.amazonaws.com")
        return Promise.reject(Object.assign(new Error("nx"), { code: "ENOTFOUND" }));
      return Promise.resolve([(k.publicHosts ?? []).includes(host) ? "52.94.1.10" : "10.0.1.5"]);
    },
    probe: (host, port) => {
      probes.push(`${host}:${port}`);
      let result: ProbeResult = "connected";
      if (host.startsWith("sts.") && host !== "sts.us-east-1.amazonaws.com")
        result = k.egressConnected ? "connected" : "timeout";
      if ((k.unreachable ?? []).includes(host)) result = "timeout";
      return Promise.resolve(result);
    },
    caller: k.caller ?? (() => Promise.resolve(hub())),
    now: () => NOW,
    timeoutMs: 10,
  };
}

function podEstate(options: Parameters<typeof makeEstate>[0] = {}) {
  const paths = makeEstate(options);
  writeFileSync(join(dirname(paths.namespaceFile), "token"), "eyJ.projected.token");
  return paths;
}

function row(report: PreflightReport, check: string) {
  const r = report.rows.find((x) => x.check.startsWith(check));
  if (r === undefined) throw new Error(`no row ${check}: ${report.rows.map((x) => x.check).join(" | ")}`);
  return r;
}

describe("warden preflight", () => {
  it("reports ECS credentials as unsupported and retains namespace and token failures", async () => {
    const paths = podEstate();
    unlinkSync(paths.namespaceFile);
    unlinkSync(join(dirname(paths.namespaceFile), "token"));
    const env = {
      ...POD_ENV,
      AWS_CONTAINER_CREDENTIAL_FULL_URI: "",
      AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/task",
    };
    const report = await runPreflight(
      { paths, env, log },
      deps({ caller: () => Promise.resolve(hub({ identity_mode: "ecs-task-role" })) }),
    );
    expect(report.config_invalid).toBe(false);
    expect(row(report, "hub credentials via Pod Identity")).toMatchObject({ status: "FAIL" });
    expect(row(report, "hub credentials via Pod Identity").detail).toContain("ECS task-role");
    expect(row(report, "namespace == config namespace").status).toBe("FAIL");
    expect(row(report, "service-account token projected").status).toBe("FAIL");
    expect(report.exit_code).not.toBe(0);
  });

  it("does not report ECS hosting ready when Kubernetes signals are absent", async () => {
    const report = await runPreflight(
      {
        paths: podEstate(),
        env: { AWS_REGION: "us-east-1", AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/task" },
        log,
      },
      deps(),
    );
    expect(row(report, "hub credentials via Pod Identity")).toMatchObject({ status: "FAIL" });
    expect(row(report, "hub credentials via Pod Identity").detail).toContain("WARDEN_RUNTIME is not ecs");
    expect(report.exit_code).not.toBe(0);
  });

  // On Fargate there is no namespace file, no service-account token and no Pod Identity agent. The checks are the
  // ones a task really has: its metadata, its role, and the config objects the install service pinned.
  describe("on an ECS task", () => {
    const CLUSTER = `arn:aws:ecs:us-east-1:${HUB}:cluster/wardensec`;
    const TASK_ID = "a".repeat(32);
    const METADATA = {
      Cluster: CLUSTER,
      TaskARN: `arn:aws:ecs:us-east-1:${HUB}:task/wardensec/${TASK_ID}`,
      LaunchType: "FARGATE",
    };
    const ECS_ENV: Readonly<Record<string, string>> = {
      WARDEN_RUNTIME: "ecs",
      WARDEN_INSTALL_ID: "abcd1234",
      ECS_CONTAINER_METADATA_URI_V4: "http://169.254.170.2/v4/abc-123",
      AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/task",
      AWS_REGION: "us-east-1",
      HTTPS_PROXY: "http://egress.wardensec.local:3128",
      NO_PROXY: "169.254.170.2",
    };
    const ecsHub = (): HubSession =>
      hub({
        arn: `arn:aws:sts::${HUB}:assumed-role/Wardensec-Hub-ReadOnly/${TASK_ID}`,
        session_name: TASK_ID,
        identity_mode: "ecs-task-role",
      });
    const sha = (text: string) => createHash("sha256").update(text).digest("hex");

    // An estate with no namespace file and no token, as a task has, and the pins that match its config file.
    function taskEstate(): { paths: ReturnType<typeof makeEstate>; env: Record<string, string> } {
      const paths = makeEstate({ namespace: null });
      const configSha = sha(readFileSync(paths.configFile, "utf8"));
      const boot = JSON.stringify({
        config: { key: `gate/runtime/${configSha}`, version: "v1", sha256: configSha },
      });
      return { paths, env: { ...ECS_ENV, WARDEN_ECS_BOOT: boot } };
    }
    const ecsDeps = (k: Knobs & { metadata?: unknown } = {}) => ({
      ...deps({ ...k, caller: k.caller ?? (() => Promise.resolve(ecsHub())) }),
      metadata: () => Promise.resolve(k.metadata ?? METADATA),
    });

    it("checks the task's metadata, role and config objects, and asks for no namespace file, token or Pod Identity agent", async () => {
      const { paths, env } = taskEstate();
      const d = ecsDeps();
      const report = await runPreflight({ paths, env, log }, d);
      expect(report.rows.filter((r) => r.status === "FAIL")).toEqual([]);
      expect(report).toMatchObject({ mode: "ecs", gaps: 0, exit_code: 0 });
      expect(row(report, "ECS task metadata names a Fargate task").detail).toContain(`task ${TASK_ID}`);
      expect(row(report, "cluster == config namespace").detail).toBe(`cluster wardensec in account ${HUB}`);
      expect(row(report, "task credentials and metadata reached directly").status).toBe("PASS");
      expect(row(report, "config objects equal").detail).toContain("each file holds the bytes");
      expect(row(report, "scanner secret taken out of the environment").status).toBe("PASS");
      expect(row(report, "hub credentials via the ECS task role").status).toBe("PASS");
      expect(row(report, "caller is the hub role").status).toBe("PASS");
      expect(row(report, "fingerprint_hmac_key mounted").detail).toBe("32 bytes");
      expect(row(report, "direct cross-region egress dropped (security groups)").status).toBe("PASS");
      // No Kubernetes row of any kind, and no probe of the kube-apiserver or the Pod Identity agent.
      const names = report.rows.map((r) => r.check).join(" | ");
      for (const gone of ["kube-apiserver", "namespace == config", "service-account token", "Pod Identity"])
        expect(names).not.toContain(gone);
      expect(d.probes.join(" ")).not.toContain("169.254.170.23");
      expect(d.resolved).toEqual([]);
      expect(renderPreflight(report).split("\n")[0]).toContain(" · ecs · instance wardensec");
    });

    it("fails a task that runs in another cluster than the config names", async () => {
      const { paths, env } = taskEstate();
      const other = {
        ...METADATA,
        Cluster: CLUSTER.replace("/wardensec", "/elsewhere"),
        TaskARN: METADATA.TaskARN.replace("/wardensec/", "/elsewhere/"),
      };
      const report = await runPreflight({ paths, env, log }, ecsDeps({ metadata: other }));
      expect(row(report, "cluster == config namespace")).toMatchObject({ status: "FAIL" });
      expect(row(report, "cluster == config namespace").detail).toContain("cluster elsewhere");
      expect(report.exit_code).toBe(2);
    });

    it("fails, in plain words, when the task metadata cannot be read or is not Fargate's", async () => {
      const { paths, env } = taskEstate();
      const down = { ...ecsDeps(), metadata: () => Promise.reject(new Error("down")) };
      const a = await runPreflight({ paths, env, log }, down);
      expect(row(a, "ECS task metadata names a Fargate task")).toMatchObject({ status: "FAIL" });
      expect(row(a, "ECS task metadata names a Fargate task").detail).toContain("could not be read");
      expect(row(a, "cluster == config namespace").status).toBe("SKIP");
      const ec2 = await runPreflight({ paths, env, log }, ecsDeps({ metadata: { ...METADATA, LaunchType: "EC2" } }));
      expect(row(ec2, "ECS task metadata names a Fargate task").status).toBe("FAIL");
      const noUri = { ...env, ECS_CONTAINER_METADATA_URI_V4: "" };
      const b = await runPreflight({ paths, env: noUri, log }, ecsDeps());
      expect(row(b, "ECS task metadata names a Fargate task").status).toBe("FAIL");
    });

    it("fails a config file that differs from the bytes the install service pinned, or is missing", async () => {
      const { paths, env } = taskEstate();
      writeFileSync(paths.configFile, `${readFileSync(paths.configFile, "utf8")}# tampered\n`);
      const changed = await runPreflight({ paths, env, log }, ecsDeps());
      expect(row(changed, "config objects equal")).toMatchObject({ status: "FAIL" });
      expect(row(changed, "config objects equal").detail).toContain("differs from the sha256 the install service set");
      const none = await runPreflight({ paths, env: { ...env, WARDEN_ECS_BOOT: "" }, log }, ecsDeps());
      expect(row(none, "config objects equal").status).toBe("FAIL");
      expect(row(none, "config objects equal").detail).toContain("the ECS start did not run");
      const egress = JSON.stringify({
        egress: { key: `gate/runtime/${"c".repeat(64)}`, version: "v", sha256: "c".repeat(64) },
      });
      const absent = await runPreflight({ paths, env: { ...env, WARDEN_ECS_BOOT: egress }, log }, ecsDeps());
      expect(row(absent, "config objects equal").detail).toContain("is absent or unreadable");
    });

    it("fails a scanner secret left in the environment, and credentials that are not the task role's", async () => {
      const { paths, env } = taskEstate();
      const leaky = await runPreflight({ paths, env: { ...env, WARDEN_SCANNER_SECRET: "{}" }, log }, ecsDeps());
      expect(row(leaky, "scanner secret taken out of the environment").status).toBe("FAIL");
      const { AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: _gone, ...noCreds } = env;
      const report = await runPreflight(
        { paths, env: noCreds, log },
        ecsDeps({ caller: () => Promise.resolve(ecsHub()) }),
      );
      expect(row(report, "hub credentials via the ECS task role").status).toBe("FAIL");
      const failed = await runPreflight(
        { paths, env, log },
        ecsDeps({ caller: () => Promise.reject(new SecretMissingError("x")) }),
      );
      expect(row(failed, "sts:GetCallerIdentity").detail).toContain("task role's credential address did not answer");
    });

    it("fails a proxied metadata address and a task role that is not the hub role", async () => {
      const { paths, env } = taskEstate();
      const report = await runPreflight(
        { paths, env: { ...env, NO_PROXY: "s3.us-east-1.amazonaws.com" }, log },
        ecsDeps({
          caller: () =>
            Promise.resolve(
              hub({
                arn: `arn:aws:sts::${HUB}:assumed-role/Wardensec-Console/${TASK_ID}`,
                role_arn: `arn:aws:iam::${HUB}:role/Wardensec-Console`,
                identity_mode: "ecs-task-role",
              }),
            ),
        }),
      );
      expect(row(report, "task credentials and metadata reached directly").status).toBe("FAIL");
      expect(row(report, "caller is the hub role")).toMatchObject({ status: "FAIL" });
      expect(row(report, "caller is the hub role").detail).toContain("task definition names another task role");
    });

    it("does not change what a Kubernetes pod is asked: a pod without WARDEN_RUNTIME keeps every EKS row", async () => {
      const report = await runPreflight({ paths: podEstate(), env: POD_ENV, log }, deps());
      expect(report.mode).toBe("pod");
      expect(row(report, "direct cross-region egress dropped (NetworkPolicy)").status).toBe("PASS");
      expect(report.rows.some((r) => r.check.includes("ECS"))).toBe(false);
    });
  });

  it("reports a clean pod as COMPLETE with every section PASS and exit 0", async () => {
    const d = deps();
    const report = await runPreflight({ paths: podEstate(), env: POD_ENV, log }, d);
    expect(report.mode).toBe("pod");
    expect(report.instance_id).toBe("wardensec");
    expect(report.rows.filter((r) => r.status === "FAIL")).toEqual([]);
    expect(report).toMatchObject({ gaps: 0, config_invalid: false, exit_code: 0 });
    expect(row(report, "config.yaml validates").detail).toContain(
      "instance wardensec · aws true · k8s true · accounts auto",
    );
    // no policy mount, so no row for one.
    expect(report.rows.some((r) => r.check.includes("policy files"))).toBe(false);
    expect(row(report, "admission.managers are service accounts").status).toBe("PASS");
    expect(row(report, "standing self findings").detail).toContain(
      "workload.dedicated_node false → the scanner shares nodes with your workloads",
    );
    expect(row(report, "mounted config carries no unrendered").status).toBe("PASS");
    expect(row(report, "CronJob env rendered").status).toBe("PASS");
    expect(row(report, "composer env").detail).toBe("set");
    expect(row(report, "kube-apiserver ClusterIP").detail).toBe("10.100.0.1:443 connected");
    expect(row(report, "namespace == config namespace").detail).toBe("namespace wardensec");
    expect(row(report, "service-account token projected").status).toBe("PASS");
    expect(row(report, "Pod Identity agent reachable").detail).toBe("169.254.170.23:80 connected");
    expect(row(report, "endpoint hosts resolve").detail).toBe("14 hosts → RFC 1918/6598");
    expect(row(report, "regional clients endpoint-served").detail).toBe(
      "14 regional clients direct · iam, organizations, account proxied (global)",
    );
    expect(row(report, "egress proxy reachable").detail).toBe(
      "wardensec-egress.wardensec.svc.cluster.local:3128 connected",
    );
    expect(row(report, "direct cross-region egress dropped").detail).toBe(
      "sts.ap-northeast-1.amazonaws.com:443 timeout",
    );
    expect(row(report, "sts:GetCallerIdentity").detail).toContain(
      `arn:aws:sts::${HUB}:assumed-role/Wardensec-Hub-ReadOnly/`,
    );
    expect(row(report, "caller account == state.bucket account").detail).toBe(`hub account ${HUB}`);
    expect(row(report, "caller is the hub role").status).toBe("PASS");
    expect(row(report, "hub credentials via Pod Identity").status).toBe("PASS");
    expect(row(report, "watched account roles (dry").detail).toContain("ExternalId present");
    expect(row(report, "fingerprint_hmac_key mounted").detail).toBe("32 bytes");
    // No AssumeRole, no state read: only the injected seams were touched.
    expect(d.resolved).toHaveLength(14);
    const text = renderPreflight(report);
    expect(text.split("\n")[0]).toMatch(
      /^WARDEN PREFLIGHT · 2026-09-09T06:00:00.000Z · warden \d+\.\d+\.\d+ · pod · instance wardensec$/,
    );
    expect(text).toContain("ID  SECTION       CHECK");
    expect(text).not.toMatch(/§|\(row \d+\)/);
    expect(text).toMatch(/\nC1 {2}config +config\.yaml validates +PASS +instance wardensec/);
    expect(text.trimEnd().split("\n").at(-1)).toBe("result: COMPLETE · no gaps · exit 0");
  });

  // policy.yaml and allowlists.yaml are retired. The row names only the files read, and a retired file left in the mount is
  // neither read nor listed.
  // No policy file is read, so preflight has no policy-mount row and names no file an
  // older install left in its old mount. This replaces the "files still read" row's test, whose subject is gone.
  it("has no policy-mount row and names no file an older install left in the old mount", async () => {
    const paths = podEstate({
      policy: "rules:\n  packs:\n    - core\n",
      allowlists: "allowlists:\n  cdn_provider: fastly\n",
      suppressions: "suppressions: []\n",
      operators: "",
    });
    const report = await runPreflight({ paths, env: POD_ENV, log }, deps());
    expect(report.rows.some((r) => r.check.includes("policy files"))).toBe(false);
    const text = report.rows.map((r) => `${r.check} ${r.detail}`).join(" ");
    for (const f of ["operators.yaml", "suppressions.yaml", "policy.yaml", "allowlists.yaml"])
      expect(text).not.toContain(f);
  });

  it("names every gap the network shape can show, and exits 2", async () => {
    const d = deps({
      publicHosts: ["sts.us-east-1.amazonaws.com"],
      unreachable: ["wardensec-egress.wardensec.svc.cluster.local", "169.254.170.23"],
      egressConnected: true,
    });
    const env = {
      ...POD_ENV,
      NO_PROXY: `${NO_PROXY.replace(",kms.us-east-1.amazonaws.com", "")},nx.us-east-1.amazonaws.com`,
    };
    const report = await runPreflight({ paths: podEstate(), env, log }, d);
    expect(report).toMatchObject({ gaps: 5, config_invalid: false, exit_code: 2 });
    expect(row(report, "endpoint hosts resolve")).toMatchObject({ status: "FAIL" });
    expect(row(report, "endpoint hosts resolve").detail).toContain("sts.us-east-1.amazonaws.com → public 52.94.1.10");
    expect(row(report, "endpoint hosts resolve").detail).toContain("nx.us-east-1.amazonaws.com → Error:ENOTFOUND");
    expect(row(report, "regional clients endpoint-served")).toMatchObject({
      status: "FAIL",
      detail: "would be proxied (TCP_DENIED on the scanner proxy): kms.us-east-1.amazonaws.com",
    });
    expect(row(report, "Pod Identity agent reachable")).toMatchObject({
      status: "FAIL",
      detail: "169.254.170.23:80 timeout",
    });
    expect(row(report, "egress proxy reachable").status).toBe("FAIL");
    expect(row(report, "direct cross-region egress dropped").detail).toMatch(
      /every scan makes this probe and raises SELF_DRIFT on an answer$/,
    );
    const tail = renderPreflight(report).trimEnd().split("\n").at(-1);
    expect(tail).toBe("result: PARTIAL · 5 gap(s): N4, N5, N6, N7, N8 · exit 2");
  });

  // Console-only. The row can report "there is no transport, and
  // that is the configuration", not only a gap. A row that is red on a correctly configured install is a
  // row an operator learns to ignore, which is the one failure a pre-flight may not have.
  describe("no push destination", () => {
    const consoleOnly = () => podEstate({ config: CONSOLE_ONLY_CONFIG_YAML });

    it("counts no gap for a config with no slack block", async () => {
      const report = await runPreflight({ paths: consoleOnly(), env: POD_ENV, log }, deps());
      expect(report.rows.filter((r) => r.status === "FAIL")).toEqual([]);
      expect(report.exit_code).toBe(0);
    });

    // The operator has to be told which configuration this is and what it costs, in words, or a console-only install
    // reads as a Slack install with something broken about it.
    it("names the push destinations and what an absent one costs", async () => {
      const report = await runPreflight({ paths: consoleOnly(), env: POD_ENV, log }, deps());
      const off = row(report, "push destinations");
      expect(off.status).toBe("INFO");
      // no Slack bot whatever config.yaml says; Slack is a signed incoming-webhook channel.
      expect(off.detail).toContain("no Slack bot: Slack is an incoming-webhook channel signed in the console");
      expect(off.detail).toContain("wardensec-deadman still pages — it counts runs, not notifications");
      expect(off.detail).toContain("none declared");
      const on = row(await runPreflight({ paths: podEstate(), env: POD_ENV, log }, deps()), "push destinations");
      expect(on.status).toBe("INFO");
      expect(on.detail).toContain("no Slack bot");
    });

    // A leftover block refuses the config, so the push row says so in place of a destinations list it cannot read.
    it.each([
      ["a slack block", `${MINIMAL_CONFIG_YAML}${RETIRED_SLACK_BLOCK_YAML}`],
      ["slack in notify.destinations", `${MINIMAL_CONFIG_YAML}notify:\n  destinations: [slack]\n`],
    ])("fails the config and the push row when config.yaml still carries %s", async (_name, config) => {
      const report = await runPreflight({ paths: podEstate({ config }), env: POD_ENV, log }, deps());
      const invalid = row(report, "config.yaml validates");
      expect(invalid.status).toBe("FAIL");
      expect(invalid.detail).toContain(RETIRED_SLACK_SENTENCE);
      const push = row(report, "push destinations");
      expect(push.status).toBe("FAIL");
      expect(push.detail).toContain("config.yaml still carries");
      expect(push.detail).toContain(RETIRED_SLACK_SENTENCE);
      expect(push.detail).not.toContain("none declared");
    });
  });

  it("prints the proxy without its credentials", async () => {
    const env = {
      ...POD_ENV,
      HTTPS_PROXY: "http://proxy-user:proxy-secret@wardensec-egress.wardensec.svc.cluster.local:3128",
    };
    const d = deps();
    const report = await runPreflight({ paths: podEstate(), env, log }, d);
    const rendered = row(report, "CronJob env rendered");
    expect(rendered.status).toBe("PASS");
    expect(rendered.detail).toContain(
      "HTTPS_PROXY http://wardensec-egress.wardensec.svc.cluster.local:3128 (credentials redacted)",
    );
    expect(rendered.detail).not.toContain("proxy-secret");
    expect(JSON.stringify(report)).not.toContain("proxy-secret");
  });

  it("puts an invalid config in the first row, still runs the credential-less checks, and exits 65", async () => {
    const paths = podEstate({ config: `${MINIMAL_CONFIG_YAML}partition: aws-cn\n` });
    const report = await runPreflight({ paths, env: POD_ENV, log }, deps());
    expect(report).toMatchObject({ config_invalid: true, exit_code: 65, instance_id: null });
    expect(row(report, "config.yaml validates")).toMatchObject({ status: "FAIL" });
    expect(row(report, "config.yaml validates").detail).toContain("PARTITION_UNSUPPORTED");
    expect(row(report, "kube-apiserver ClusterIP").status).toBe("PASS");
    expect(row(report, "caller account == state.bucket account").status).toBe("SKIP");
    expect(renderPreflight(report)).toContain("result: CONFIG_INVALID · exit 65");
    const missing = { ...paths, configFile: `${paths.configFile}.absent` };
    expect((await runPreflight({ paths: missing, env: POD_ENV, log }, deps())).exit_code).toBe(65);
  });

  it.each([
    ["a duplicate key", `${MINIMAL_CONFIG_YAML}password: hunter2\npassword: hunter2\n`],
    ["an unclosed quote", `${MINIMAL_CONFIG_YAML}password: "hunter2\n`],
  ])("never prints what the YAML parser quoted from the file: %s", async (_name, config) => {
    const paths = podEstate({ config });
    expect(() => loadConfig({ paths, env: {} })).toThrow("hunter2");
    const report = await runPreflight({ paths, env: POD_ENV, log }, deps());
    expect(row(report, "config.yaml validates").detail).toMatch(
      /^CONFIG_INVALID in \S+: top level: not valid YAML \(line \d+, column \d+\)$/,
    );
    expect(renderPreflight(report)).not.toContain("hunter2");
    expect(JSON.stringify(report)).not.toContain("hunter2");
    expect(report.exit_code).toBe(65);
  });

  it("redacts a secret from the path and from a refused key", async () => {
    const paths = podEstate({ config: `${MINIMAL_CONFIG_YAML}AKIAIOSFODNN7EXAMPLE: 1\n` });
    const report = await runPreflight({ paths, env: POD_ENV, log }, deps());
    expect(row(report, "config.yaml validates").detail).toContain("[REDACTED:aws_access_key_id]");
    const missing = { ...paths, configFile: "/srv/AKIAIOSFODNN7EXAMPLE/config.yaml" };
    const absent = await runPreflight({ paths: missing, env: POD_ENV, log }, deps());
    expect(row(absent, "config.yaml validates").detail).toBe(
      "CONFIG_MISSING in /srv/[REDACTED:aws_access_key_id]/config.yaml: top level: file not found",
    );
    expect(JSON.stringify([report, absent])).not.toContain("AKIA");
  });

  it("prints a refused caller's issues through the same redaction", async () => {
    const refused = new ConfigInvalidError("PARTITION_UNSUPPORTED", "sts:GetCallerIdentity", [
      { path: "partition", message: "caller partition AKIAIOSFODNN7EXAMPLE != configured aws" },
    ]);
    const report = await runPreflight(
      { paths: podEstate(), env: POD_ENV, log },
      deps({ caller: () => Promise.reject(refused) }),
    );
    expect(row(report, "sts:GetCallerIdentity").detail).toBe(
      "PARTITION_UNSUPPORTED: partition: caller partition [REDACTED:aws_access_key_id] != configured aws (exit 65 at run)",
    );
  });

  // no suppression is read from the mount any more, so the subject "malformed suppressions" left with the file; the
  // placeholder now sits in the one policy file still read.
  it("flags human admission managers, a leftover placeholder and unrendered env, and reads no suppressions", async () => {
    const paths = podEstate({
      config: `${MINIMAL_CONFIG_YAML}identity:\n  mode: irsa\n`.replace(
        'managers: ["system:serviceaccount:gitops:application-controller"]',
        'managers: ["kubernetes-admin"]',
      ),
      suppressions: `suppressions:\n  - ${JSON.stringify(suppression())}\n  - { id: S-0013, rule_id: V-004 }\n`,
      operators: "# rendered from <CLOUDTRAIL_SOURCE>\n",
    });
    const env = { ...POD_ENV, NO_PROXY: "<generated: agent address>", HTTPS_PROXY: "", WARDEN_IMAGE_DIGEST: "" };
    const report = await runPreflight({ paths, env, log }, deps());
    expect(report.rows.some((r) => r.check.includes("suppressions"))).toBe(false);
    expect(row(report, "admission.managers are service accounts")).toMatchObject({ status: "INFO" });
    expect(row(report, "admission.managers are service accounts").detail).toContain("kubernetes-admin");
    expect(row(report, "standing self findings").detail).toContain("IDENTITY_MODE_IRSA");
    // no policy mount is read, so an operators.yaml an older install left is never scanned (or loaded).
    expect(row(report, "mounted config carries no unrendered").status).not.toBe("FAIL");
    expect(row(report, "mounted config carries no unrendered").detail).not.toContain("operators.yaml");
    expect(row(report, "CronJob env rendered")).toMatchObject({
      status: "FAIL",
      detail: "NO_PROXY unrendered · HTTPS_PROXY unset",
    });
    expect(row(report, "composer env").detail).toContain("absent: WARDEN_IMAGE_DIGEST");
    expect(row(report, "hub credentials via Pod Identity")).toMatchObject({ status: "INFO" });
    expect(report.exit_code).toBe(2);
  });

  it("reads the identity chain dry: account, hub role, mode, watched account, secrets", async () => {
    const listed = `${MINIMAL_CONFIG_YAML}accounts:\n  - { id: "${HUB}" }\n  - { id: "210987654321" }\n  - { id: "333333333333", external_id_ref: ext_333 }\norg:\n  mode: management\n`;
    const paths = podEstate({
      config: listed,
      secrets: { fingerprint_hmac_key: Buffer.alloc(16, 1).toString("base64") },
    });
    const report = await runPreflight(
      { paths, env: POD_ENV, log },
      deps({
        caller: () =>
          Promise.resolve(hub({ account: "999999999999", role_arn: `arn:aws:iam::999999999999:role/other` })),
      }),
    );
    expect(row(report, "caller account == state.bucket account")).toMatchObject({ status: "FAIL" });
    expect(row(report, "caller is the hub role")).toMatchObject({ status: "FAIL" });
    const spokes = row(report, "watched account roles (dry");
    expect(spokes.status).toBe("FAIL");
    expect(spokes.detail).toContain(
      `arn:aws:iam::${HUB}:role/Wardensec-Spoke-ReadOnly, arn:aws:iam::210987654321:role/Wardensec-Spoke-ReadOnly`,
    );
    expect(spokes.detail).toContain("ExternalId ABSENT (exit 64 at run)");
    expect(spokes.detail).toContain("per-account refs absent: ext_333");
    expect(spokes.detail).toContain("RoleSessionName wardensec-<run_id>, SourceIdentity wardensec-run-<run_id>");
    expect(row(report, "fingerprint_hmac_key mounted")).toMatchObject({
      status: "FAIL",
      detail: "16 bytes (< 32: exit 65 at run)",
    });

    const noCreds = await runPreflight(
      { paths: podEstate(), env: { ...POD_ENV, AWS_CONTAINER_CREDENTIAL_FULL_URI: "" }, log },
      deps({ caller: () => Promise.reject(new SecretMissingError("aws-credentials", "no AWS credentials")) }),
    );
    expect(row(noCreds, "sts:GetCallerIdentity").detail).toContain(
      "Pod Identity association wardensec/wardensec (row 6.2)",
    );
    expect(noCreds.rows.filter((r) => r.section === "identity")).toHaveLength(1);
    const noRegion = await runPreflight({ paths: podEstate(), env: { ...POD_ENV, AWS_REGION: "" }, log }, deps());
    expect(row(noRegion, "sts:GetCallerIdentity").detail).toContain("AWS_REGION unset");
    expect(row(noRegion, "CronJob env rendered").detail).toContain("AWS_REGION unset");
  });

  it("skips the pod-only sections on a laptop and reports the analyst caller as information", async () => {
    const report = await runPreflight(
      { paths: makeEstate(), env: LAPTOP_ENV, log },
      deps({
        caller: () =>
          Promise.resolve(
            hub({
              arn: `arn:aws:sts::${HUB}:assumed-role/analyst/me`,
              role_arn: `arn:aws:iam::${HUB}:role/analyst`,
              session_name: "me",
            }),
          ),
      }),
    );
    expect(report.mode).toBe("laptop");
    expect(report.exit_code).toBe(0);
    expect(row(report, "CronJob env rendered").status).toBe("SKIP");
    expect(row(report, "network shape")).toMatchObject({ status: "SKIP" });
    expect(row(report, "caller is the hub role")).toMatchObject({ status: "INFO" });
    expect(row(report, "hub credentials via Pod Identity").status).toBe("SKIP");
    expect(row(report, "watched account roles (dry").detail).toContain("ExternalId n/a on a laptop");
    expect(row(report, "fingerprint_hmac_key mounted").status).toBe("SKIP");
  });

  // This suite's subject changed: the values file, its placeholder ledger and the overlay it rendered are retired with
  // the kustomize tree, so preflight reads none of them and the CLI takes neither flag.

  it("runs through the CLI: prints the table and returns the report's exit code", async () => {
    const out: string[] = [];
    const commands = testCommands({ preflight: makePreflightCommand(deps()) });
    const code = await dispatch(["preflight"], {
      commands,
      paths: podEstate(),
      env: POD_ENV,
      log,
      stdout: (s) => void out.push(s),
      stderr: () => undefined,
    });
    expect(code).toBe(0);
    expect(out.join("")).toContain("result: COMPLETE · no gaps · exit 0");
    const invalid = await dispatch(["preflight"], {
      commands,
      paths: podEstate({ config: `${MINIMAL_CONFIG_YAML}partition: aws-cn\n` }),
      env: POD_ENV,
      log,
      stdout: (s) => void out.push(s),
      stderr: () => undefined,
    });
    expect(invalid).toBe(65);
    expect(out.join("")).toContain("result: CONFIG_INVALID · exit 65");
  });

  it("classifies private addresses, scans placeholders and maps every SDK client to a host or the proxy", () => {
    for (const ip of ["10.0.1.5", "172.20.0.1", "192.168.1.1", "100.64.3.4", "fd00:ec2::23"])
      expect(isPrivateAddress(ip)).toBe(true);
    for (const ip of ["52.94.1.10", "169.254.170.23", "2600:1f18::1", "not-an-ip"])
      expect(isPrivateAddress(ip)).toBe(false);
    expect(leftoverPlaceholders("a <REGION> b <VPCE_ENI> <REGION> <you> <T>")).toEqual(["REGION", "T", "VPCE_ENI"]);
    expect(
      Object.entries(ENDPOINT_HOST)
        .filter(([, h]) => h === null)
        .map(([s]) => s),
      // The three global services, and S3 Control: home-region but with no PrivateLink service of its own, so it
      // rides the proxy like them.
      // and the vulnerability collectors' clients, which ride the proxy in every region.
    ).toEqual([
      "account",
      "athena",
      "iam",
      "organizations",
      "s3control",
      "inspector2",
      "ecr",
      "ecs",
      "ssm",
      "lambda",
      "elasticache",
      "memorydb",
      "opensearch",
      "kafka",
      "mq",
      "elasticbeanstalk",
    ]);
    expect(ENDPOINT_HOST.cloudwatch).toBe("monitoring");
    expect(ENDPOINT_HOST.accessanalyzer).toBe("access-analyzer");
  });
});
