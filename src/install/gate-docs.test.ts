import { describe, expect, it } from "vitest";
import { parse as parseYaml } from "yaml";
import { parseEgressConfig } from "../egress/config.js";
import { WardenConfig } from "../model/config.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import {
  ACCOUNT,
  ecsValuesForRender,
  fullEnv,
  MEMBER_ACCOUNT,
  REGION,
  valuesForRender,
} from "./__fixtures__/value-env.js";
import {
  admissionShapes,
  CONFIG_WIRING_SOURCES,
  EGRESS_SCANNER_HOSTS,
  EXTERNAL_SECRETS_DEFAULT,
  egressConfigText,
  egressHostClass,
  egressHosts,
  gateDocs,
  gateRuntimeDocs,
} from "./gate-docs.js";
import { Resolver } from "./param-sources.js";

// the gate's documents from its own reads.

// The egress document is the in-house proxy's allowlist (src/egress/config.ts), not a squid.conf; the assertions
// below changed subject with it and hold the same hosts.
const allowOf = (env = fullEnv()): Map<string, string> => {
  const d = env.context.hosting === "ecs" ? gateRuntimeDocs(env) : gateDocs(env);
  if (!d.ok) throw new Error(d.reasons.join("; "));
  expect(Object.keys(d.docs.egressConfig)).toEqual(["egress.json"]);
  const p = parseEgressConfig(d.docs.egressConfig["egress.json"] as string);
  if (!p.ok) throw new Error(p.reason);
  return new Map(p.config.hosts);
};

describe("gateDocs", () => {
  it("keeps the Kubernetes config writer scoped to EKS", () => {
    const env = fullEnv();
    expect(gateDocs({ ...env, context: { ...env.context, hosting: "ecs" } })).toEqual({
      ok: false,
      reasons: ["refused: Kubernetes config for ECS hosting"],
    });
    expect(gateDocs({ ...env, context: { ...env.context, hosting: "eks" } })).toEqual(gateDocs(env));
  });

  it("names every unread input, and writes nothing", () => {
    const env = fullEnv();
    delete (env.outputs.hub as Record<string, string>).StateBucketName;
    delete env.estate["network.endpointServices"];
    const d = gateDocs(env);
    expect(d.ok).toBe(false);
    if (d.ok) return;
    expect(d.reasons).toContain("not read: output hub StateBucketName");
    expect(d.reasons).toContain("not read: network.endpointServices");
  });

  it("refuses an edge line of another account by key, never by value", () => {
    const env = fullEnv();
    (env.outputs.edge as Record<string, string>).ValuesForRender = JSON.stringify({
      ...valuesForRender,
      account: "222222222222",
    });
    const d = gateDocs(env);
    expect(d.ok).toBe(false);
    if (d.ok) return;
    expect(d.reasons).toContain("refused: config.yaml console.hostname");
    expect(d.reasons.join(" ")).not.toContain("222222222222");
  });

  it("gives the console instance_id = the base stack's InstallId, the id the notary is given too", () => {
    const d = gateDocs(fullEnv());
    if (!d.ok) throw new Error(d.reasons.join("; "));
    expect(WardenConfig.parse(parseYaml(d.docs.config["config.yaml"] as string)).instance_id).toBe("abcdefgh");
    const env = fullEnv();
    (env.outputs.base as Record<string, string>).InstallId = "wardensec";
    const bad = gateDocs(env);
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.reasons).toContain("refused: config.yaml instance_id");
  });

  it("writes the External Secrets controller an approver signed, else the release's default, and never guesses", () => {
    const controller = (env = fullEnv()) => {
      const d = gateDocs(env);
      if (!d.ok) throw new Error(d.reasons.join("; "));
      return WardenConfig.parse(parseYaml(d.docs.config["config.yaml"] as string)).admission.controllers
        .external_secrets;
    };
    expect(controller()).toBe(EXTERNAL_SECRETS_DEFAULT);
    const signed = fullEnv();
    signed.keeper.esoServiceAccount = "system:serviceaccount:platform:eso";
    expect(controller(signed)).toBe("system:serviceaccount:platform:eso");
    signed.keeper.esoServiceAccount = "system:serviceaccount:wardensec:eso";
    expect(gateDocs(signed)).toEqual({
      ok: false,
      reasons: ["refused: config.yaml admission.controllers.external_secrets"],
    });
    const unread = fullEnv();
    delete unread.keeper.esoServiceAccount;
    const d = gateDocs(unread);
    expect(d.ok).toBe(false);
    if (!d.ok) expect(d.reasons).toContain("not read: approver choice esoServiceAccount");
    const person = fullEnv();
    person.keeper.esoServiceAccount = "kubernetes-admin";
    const refused = gateDocs(person);
    expect(refused.ok).toBe(false);
    if (!refused.ok) expect(refused.reasons).toContain("refused: config.yaml admission.controllers.external_secrets");
  });

  it("is the same document for the same reads", () => {
    expect(JSON.stringify(gateDocs(fullEnv()))).toBe(JSON.stringify(gateDocs(fullEnv())));
  });

  it("allows home endpoint services direct and everything else through the proxy", () => {
    const allow = allowOf();
    expect(allow.get("iam.amazonaws.com")).toBe("global_api");
    // sts has an interface endpoint at home (the fixture's), so it is NO_PROXY there and not on the list.
    expect(allow.has(`sts.${REGION}.amazonaws.com`)).toBe(false);
    expect(allow.get(`ec2.${REGION}.amazonaws.com`)).toBe("regional_api");
    expect(allow.get("sts.us-east-1.amazonaws.com")).toBe("sts");
    expect(allow.get(`inspector2.${REGION}.amazonaws.com`)).toBe("regional_api");
    expect(allow.get(`public-keys.auth.elb.${REGION}.amazonaws.com`)).toBe("regional_api");
    // exact hosts only: no wildcard, no suffix entry.
    expect([...allow.keys()].some((h) => h.startsWith(".") || h.includes("*"))).toBe(false);
  });

  it.each(["ecs", "eks"] as const)("limits control and query hosts on %s", (hosting) => {
    const env = fullEnv();
    const context = { ...env.context, hosting };
    if (hosting === "ecs") {
      env.outputs.edge = { ValuesForRender: JSON.stringify(ecsValuesForRender) };
      env.outputs.runtime = { EdgeSubnetCidrs: ecsValuesForRender.edge_subnet_cidrs.join(",") };
    }
    const allow = (enabled: string) =>
      allowOf({ ...env, context, outputs: { ...env.outputs, hub: { ...env.outputs.hub, FlowLogsEnabled: enabled } } });
    const off = allow("off");
    expect(off.get(`bedrock.${REGION}.amazonaws.com`)).toBe("regional_api");
    expect(off.has("bedrock.us-east-1.amazonaws.com")).toBe(false);
    expect([...off.keys()].some((h) => h.includes("bedrock-runtime") || h.startsWith("athena."))).toBe(false);
    const on = allow("on");
    expect(on.get(`athena.${REGION}.amazonaws.com`)).toBe("regional_api");
    expect(on.get("athena.us-east-1.amazonaws.com")).toBe("regional_api");
    expect(on.has("athena.ap-south-1.amazonaws.com")).toBe(false);
  });

  it("lists S3 Control's exact host at home for each named account, and the config names the same hosts", () => {
    const allow = allowOf();
    const hosts = [ACCOUNT, MEMBER_ACCOUNT].map((a) => `${a}.s3-control.${REGION}.amazonaws.com`);
    for (const h of hosts) expect(allow.get(h)).toBe("s3");
    // Only the named accounts' hosts, only at home: no bare, suffix or other-region S3 Control entry.
    expect([...allow.keys()].filter((h) => h.includes("s3-control")).sort()).toEqual(hosts);
    const d = gateDocs(fullEnv());
    if (!d.ok) throw new Error(d.reasons.join("; "));
    const config = WardenConfig.parse(parseYaml(d.docs.config["config.yaml"] as string));
    expect(config.network.proxied_home_hosts).toEqual(hosts);
  });

  it("writes neither document while the named accounts are unread, and names that read", () => {
    const env = fullEnv();
    env.estate["authority.watchAccounts"] = { ok: false, notRead: "not read: a scope.accounts value" };
    const d = gateDocs(env);
    expect(d.ok).toBe(false);
    if (!d.ok) expect(d.reasons).toContain("not read: a scope.accounts value");
    for (const bad of [[], ["12345"], [ACCOUNT, "*"], ACCOUNT]) {
      const e = fullEnv();
      e.estate["authority.watchAccounts"] = { ok: true, value: bad };
      expect(gateDocs(e).ok, JSON.stringify(bad)).toBe(false);
      // Each document refuses it on its own: the config's hosts, and the egress list's.
      expect(new Resolver(e, CONFIG_WIRING_SOURCES).value("network.proxied_home_hosts").ok).toBe(false);
    }
    const hosts = { region: REGION, proxiedRegions: [], endpointServices: [], workloadHosts: [], console: false };
    for (const bad of [["12345"], ACCOUNT, null])
      expect(() => egressHosts({ ...hosts, s3ControlAccounts: bad as never })).toThrow("not an account id");
    expect(() =>
      egressHosts({ ...hosts, s3ControlAccounts: [`${ACCOUNT}.s3-control.${REGION}.amazonaws.com#`] }),
    ).toThrow();
    expect(egressHosts({ ...hosts, s3ControlAccounts: [] }).some((h) => h.includes("s3-control"))).toBe(false);
  });

  it("classes every host by where it came from: the model's host, global, sts, s3, logs, the rest regional", () => {
    const workload = ["api.model.example"];
    expect(egressHostClass("api.model.example", workload)).toBe("model_router");
    expect(egressHostClass("iam.amazonaws.com", workload)).toBe("global_api");
    expect(egressHostClass("sts.eu-west-1.amazonaws.com", workload)).toBe("sts");
    expect(egressHostClass("s3-control.eu-west-1.amazonaws.com", workload)).toBe("s3");
    expect(egressHostClass("111122223333.s3-control.eu-west-1.amazonaws.com", workload)).toBe("s3");
    expect(egressHostClass("logs.eu-west-1.amazonaws.com", workload)).toBe("logs");
    expect(egressHostClass("ssm.eu-west-1.amazonaws.com", workload)).toBe("regional_api");
  });

  it("reads the separate webhook output on explicit and default EKS hosting", () => {
    const env = fullEnv();
    const hooks = ["hooks.example.test", "hooks.slack.com", "logs.example.test"];
    env.outputs.hub = { ...env.outputs.hub, WorkloadEgressHosts: "models.example.test", WebhookHosts: hooks.join(",") };
    for (const context of [env.context, { ...env.context, hosting: "eks" as const }]) {
      const allow = allowOf({ ...env, context });
      for (const host of hooks) expect(allow.get(host), host).toBe("global_api");
      expect(allow.has("models.example.test")).toBe(false);
    }
    env.outputs.hub = { ...env.outputs.hub, WebhookHosts: "" };
    for (const host of hooks) expect(allowOf(env).has(host)).toBe(false);
  });

  it.each([
    "10.0.0.1",
    "hooks.example.123",
    "a.test,bad host",
    "*.example.test",
    "hooks.example.test:443",
    "a.test,",
    "https://hooks.example.test",
    `${"a".repeat(63)}.${"b.".repeat(100)}test`,
    Array.from({ length: 33 }, (_, n) => `host-${n}.example.test`).join(","),
  ])("refuses a malformed EKS webhook host list without rendering any document (%#)", (WebhookHosts) => {
    const env = fullEnv();
    env.outputs.hub = { ...env.outputs.hub, WebhookHosts };
    expect(gateDocs(env)).toEqual({ ok: false, reasons: ["refused: egress.json"] });
  });

  it("admits exact webhook hosts on ECS and refuses malformed outputs", () => {
    const env = fullEnv();
    env.outputs.edge = { ValuesForRender: JSON.stringify(ecsValuesForRender) };
    env.outputs.runtime = { EdgeSubnetCidrs: ecsValuesForRender.edge_subnet_cidrs.join(",") };
    env.outputs.hub = { ...env.outputs.hub, WebhookHosts: "hooks.example.test" };
    const ecs = { ...env, context: { ...env.context, hosting: "ecs" as const } };
    expect(allowOf(ecs).get("hooks.example.test")).toBe("global_api");
    for (const bad of [
      "*.example.test",
      "127.0.0.1",
      "https://hooks.example.test",
      Array(33).fill("hooks.example.test").join(","),
    ]) {
      env.outputs.hub = { ...env.outputs.hub, WebhookHosts: bad };
      expect(gateRuntimeDocs(ecs).ok).toBe(false);
    }
    const inputs = {
      region: REGION,
      proxiedRegions: [],
      endpointServices: [],
      workloadHosts: [],
      webhookHosts: ["hooks.example.test"],
      console: false,
      s3ControlAccounts: [],
    };
    expect(egressConfigText({ ...inputs, hosting: "ecs" })).toContain("hooks.example.test");
    expect(egressConfigText({ ...inputs, hosting: "eks" })).toContain("hooks.example.test");
  });

  it.each(["eks", "ecs"] as const)("omits a prior model route from the %s proxy", (hosting) => {
    const env = fullEnv();
    (env.outputs.hub as Record<string, string>).WorkloadEgressHosts = "models.example.test";
    if (hosting === "ecs") {
      env.outputs.edge = { ValuesForRender: JSON.stringify(ecsValuesForRender) };
      env.outputs.runtime = { EdgeSubnetCidrs: ecsValuesForRender.edge_subnet_cidrs.join(",") };
    }
    const allow = allowOf({ ...env, context: { ...env.context, hosting } });
    expect(allow.has("models.example.test")).toBe(false);
  });

  it("refuses a workload host the proxy's grammar refuses, as a reason and never a throw", () => {
    const env = fullEnv();
    (env.outputs.hub as Record<string, string>).WorkloadEgressHosts = "api.example.123";
    const d = gateDocs(env);
    expect(d.ok).toBe(false);
  });

  it("refuses a workload host list that is not host names", () => {
    const env = fullEnv();
    (env.outputs.hub as Record<string, string>).WorkloadEgressHosts = "api.example.com,evil host";
    const d = gateDocs(env);
    expect(d.ok).toBe(false);
  });

  it("admits the ECS console's regional Scheduler endpoint without opening other hosts", () => {
    const env = fullEnv();
    env.outputs.edge = { ValuesForRender: JSON.stringify(ecsValuesForRender) };
    env.outputs.runtime = { EdgeSubnetCidrs: ecsValuesForRender.edge_subnet_cidrs.join(",") };
    const hosts = allowOf({ ...env, context: { ...env.context, hosting: "ecs" } });
    expect(hosts.get("scheduler." + REGION + ".amazonaws.com")).toBe("regional_api");
    expect(hosts.has("unrelated." + REGION + ".amazonaws.com")).toBe(false);
    expect(hosts.has("scheduler." + REGION + ".amazonaws.com.example.test")).toBe(false);
  });

  it("lists each host once, sorted", () => {
    const hosts = egressHosts({
      region: REGION,
      proxiedRegions: [REGION, REGION],
      endpointServices: [],
      workloadHosts: ["api.example.com", "api.example.com"],
      console: false,
      s3ControlAccounts: [],
    });
    expect(hosts).toEqual([...new Set(hosts)].sort());
    expect(hosts).toContain("api.example.com");
  });

  // every scanner host is listed in every proxied region, a service AWS does not offer there included
  // (memory-db.ap-northeast-3): the collector names its missing address as a gap, and a later launch is read with no
  // re-render.
  it("lists every scanner host in every proxied region, ap-northeast-3's MemoryDB host included", () => {
    const regions = ["ap-northeast-3", "eu-west-1", "us-west-2"];
    const hosts = egressHosts({
      region: REGION,
      proxiedRegions: regions,
      endpointServices: [],
      workloadHosts: [],
      console: false,
      s3ControlAccounts: [],
    });
    for (const r of [REGION, ...regions])
      for (const h of EGRESS_SCANNER_HOSTS) expect(hosts).toContain(`${h}.${r}.amazonaws.com`);
    expect(hosts).toContain("memory-db.ap-northeast-3.amazonaws.com");
    expect(egressHostClass("memory-db.ap-northeast-3.amazonaws.com", [])).toBe("regional_api");
  });
});

describe("admissionShapes", () => {
  const job = (sa: string, command: string[]) => ({
    kind: "CronJob",
    metadata: { name: `j-${sa}` },
    spec: {
      jobTemplate: {
        spec: {
          template: {
            spec: {
              serviceAccountName: sa,
              containers: [
                {
                  name: "run",
                  image: "x@sha256:aa",
                  command,
                  env: [{ name: "B" }, { name: "A", value: "secret value never in a shape" }],
                  volumeMounts: [{ name: "config", mountPath: "/etc/wardensec", readOnly: true }],
                  securityContext: { readOnlyRootFilesystem: true },
                },
              ],
              volumes: [{ name: "config", configMap: { name: "c" } }],
            },
          },
        },
      },
    },
  });

  it("is per ServiceAccount, without images or env values", () => {
    const shapes = admissionShapes([
      job("wardensec", ["node", "a"]),
      job("wardensec", ["node", "b"]),
      { kind: "Service" },
    ]);
    expect(Object.keys(shapes)).toEqual(["wardensec"]);
    const parsed = JSON.parse(shapes.wardensec as string);
    expect(parsed).toHaveLength(2);
    expect(parsed[0].containers[0].env).toEqual(["A", "B"]);
    expect(shapes.wardensec).not.toContain("sha256");
    expect(shapes.wardensec).not.toContain("secret value");
    expect(parsed[0].volumes).toEqual([{ name: "config", type: "configMap" }]);
  });
});

// state.retention_days is the hub's StateRetentionDays, so the scope step holds the bucket to the operator's value.
describe("state.retention_days from the hub", () => {
  const configFrom = (days: string | undefined) => {
    const env = fullEnv();
    const hub = env.outputs.hub as Record<string, string>;
    if (days === undefined) delete hub.StateRetentionDays;
    else hub.StateRetentionDays = days;
    return gateDocs(env);
  };
  const lockedFor = (days: number) => {
    const bucket = fakeBucket();
    bucket.lock = { enabled: true, mode: "COMPLIANCE", days };
    return new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  };
  const retentionOf = (d: ReturnType<typeof gateDocs>): number => {
    if (!d.ok) throw new Error(d.reasons.join("; "));
    return WardenConfig.parse(parseYaml(d.docs.config["config.yaml"] as string)).state.retention_days;
  };

  it("passes the lock check on a bucket locked for the hub's 30 days", async () => {
    const days = retentionOf(configFrom("30"));
    expect(days).toBe(30);
    await expect(lockedFor(30).verifyLock(days)).resolves.toMatchObject({ retention_days: 30 });
  });

  it("fails closed on a bucket locked for less than the hub's value", async () => {
    const days = retentionOf(configFrom("30"));
    await expect(lockedFor(29).verifyLock(days)).rejects.toMatchObject({ code: "STATE_LOCK_UNVERIFIED" });
    await expect(lockedFor(29).verifyLock(days)).rejects.toThrow(/default retention 29 < 30 d/);
  });

  it("names the missing output of an older hub and writes nothing, never a silent 400", () => {
    const d = configFrom(undefined);
    expect(d.ok).toBe(false);
    if (!d.ok) expect(d.reasons).toContain("not read: output hub StateRetentionDays");
  });

  it("refuses an output that is not a whole number of days", () => {
    for (const bad of ["0", "thirty", "-1", "30.5", "36501"]) {
      const d = configFrom(bad);
      expect(d.ok, bad).toBe(false);
      if (!d.ok) expect(d.reasons, bad).toContain("refused: config.yaml state.retention_days");
    }
  });
});

it("renders only the signed reader's exact EKS endpoint and ARN into ECS runtime documents", () => {
  const env = fullEnv();
  const arn = `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/example`;
  const host = `reader-test.gr7.${REGION}.eks.amazonaws.com`;
  const rendered = gateRuntimeDocs({
    ...env,
    context: { ...env.context, hosting: "ecs" },
    outputs: {
      ...env.outputs,
      edge: { ...env.outputs.edge, ValuesForRender: JSON.stringify(ecsValuesForRender) },
      runtime: { ...env.outputs.runtime, EdgeSubnetCidrs: ecsValuesForRender.edge_subnet_cidrs.join(",") },
    },
    approvedEksReaders: [
      {
        arn,
        endpoint: `https://${host}`,
        installId: "abcd2345",
        accessPlan: "a".repeat(64),
        caSha256: "b".repeat(64),
        roleUid: "role-uid",
        bindingUid: "binding-uid",
      },
    ],
  });
  if (!rendered.ok) throw new Error(rendered.reasons.join(", "));
  const scanner = WardenConfig.parse(parseYaml(rendered.docs.config["config.yaml"] as string));
  const allowlist = parseEgressConfig(rendered.docs.egressConfig["egress.json"] as string);
  expect(scanner.kubernetes.enabled).toBe(false);
  expect(scanner.kubernetes.remote_eks_receipts?.[0]).toMatchObject({
    arn,
    roleUid: "role-uid",
    bindingUid: "binding-uid",
  });
  expect(scanner.kubernetes.remote_eks_arns).toEqual([arn]);
  expect(allowlist.ok && allowlist.config.hosts.get(host)).toBe("regional_api");
});
