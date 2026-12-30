import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { parse as parseYaml } from "yaml";
import { gzipFixed, readMaybeGzipTar, writeTar } from "../../tools/release/tar.js";
import type { EcsReadClient, EcsServiceRead, EcsTaskRead } from "../awslite/svc/ecs-read.js";
import { ecsValuesForRender, fullEnv } from "../install/__fixtures__/value-env.js";
import { gateDocs, gateRuntimeDocs } from "../install/gate-docs.js";
import type { ValueEnv } from "../install/values.js";
import { WardenConfig } from "../model/config.js";
import { type Json, parseTemplateStrict } from "../release/canon.js";
import { runtimeInputs, runtimePublication } from "../runtime/ecs-runtime-inputs.js";
import { ecsDirectHosts } from "../runtime/ecs-workload-render.js";
import { v010EcsTemplate } from "./__fixtures__/ecs-v010.js";
import { describedRuntime, EPOCH, ecsChart, IMAGE, RELEASE_SHA, releaseOf } from "./__fixtures__/ecs-walk-release.js";
import {
  ecsTemplateRefusals,
  RUNTIME_GATE_PARAMS,
  type RuntimeExpected,
  type RuntimePlanPorts,
  readbackIssues,
  runtimeDocKey,
  runtimeDocStore,
  runtimeFacts,
  runtimeReadback,
  runtimeReadbackReleases,
  stackReadbackIssues,
} from "./ecs-runtime.js";
import { hostingRefusal, PRE_GENESIS_STACKS, preGenesisStacks } from "./mode.js";

// The gate's plan of the ECS stack holds the template to the signed workload manifest before any change set, sets every
// value a task runs with itself, and reads the cluster back against the stack.

const sha = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const digest = (c: string) => `sha256:${c.repeat(64)}`;
const TEMPLATE_TEXT = readFileSync(
  fileURLToPath(new URL("../../infra/cloudformation/wardensec-ecs.yaml", import.meta.url)),
);
const template = (): Record<string, Json> => parseTemplateStrict(TEMPLATE_TEXT) as Record<string, Json>;
type Res = Record<string, Record<string, unknown>>;
const resources = (t: Record<string, Json>) => t.Resources as unknown as Res;
const consoleContainer = (t: Record<string, Json>) => {
  const props = resources(t).ConsoleTaskDefinition?.Properties as Record<string, unknown>;
  return (props.ContainerDefinitions as Record<string, unknown>[])[0] as Record<string, unknown>;
};

let tgz: Buffer;
let manifest: string;
let tampered: Buffer;
beforeAll(() => {
  tgz = ecsChart();
  const entries = readMaybeGzipTar(tgz);
  const file = entries.find((e) => e.path === "wardensec/ecs-workloads-v1.json");
  if (file === undefined) throw new Error("the chart holds no ECS workload manifest");
  manifest = file.data.toString("utf8");
  // A release whose signed chart carries a manifest someone edited: one more variable in the console's environment.
  const edited = manifest.replace(
    '"name": "WARDEN_CONFIG",',
    '"name": "WARDEN_EXTRA", "value": "1"}, {"name": "WARDEN_CONFIG",',
  );
  if (edited === manifest) throw new Error("the manifest edit found nothing to edit");
  file.data = Buffer.from(edited);
  tampered = gzipFixed(writeTar(entries, EPOCH));
}, 120_000);

function documentEnv(): ValueEnv {
  const env = fullEnv();
  delete env.outputs.cluster;
  env.outputs.edge = { ValuesForRender: JSON.stringify(ecsValuesForRender) };
  env.outputs.runtime = { EdgeSubnetCidrs: ecsValuesForRender.edge_subnet_cidrs.join(",") };
  return {
    ...env,
    context: { ...env.context, hosting: "ecs" },
    estate: { ...env.estate, "network.endpointServices": { ok: true, value: [] } },
    release: { ...env.release, "image index": IMAGE.index, "release sha256": RELEASE_SHA },
    docs: {},
  };
}

function ecsEnv() {
  return describedRuntime(documentEnv());
}

class Docs {
  readonly put = new Map<string, Uint8Array>();
  ports(chart: Buffer | null = tgz, env: () => ReturnType<typeof ecsEnv> = ecsEnv): RuntimePlanPorts {
    return {
      chart: async () => chart,
      env: async () => env(),
      putDoc: async (key, bytes) => {
        await Promise.resolve();
        if (!this.put.has(key)) this.put.set(key, bytes);
        return { version: `v-${key.slice(-8)}` };
      },
    };
  }
}

describe("the template held to the signed workload manifest", () => {
  it("accepts the shipped template as the manifest renders it", () => {
    expect(ecsTemplateRefusals(template(), manifest)).toEqual([]);
  });

  it.each([
    [
      "a lane that wants no task",
      (r: Res) => {
        (r.LaneService?.Properties as Record<string, unknown>).DesiredCount = 0;
      },
    ],
    [
      "a disabled scanner schedule",
      (r: Res) => {
        (r.ScannerSchedule?.Properties as Record<string, unknown>).State = "DISABLED";
      },
    ],
  ])("refuses %s by name, as a lane that does not start with the workload", (_name, spoil) => {
    const t = template();
    spoil(resources(t));
    const details = ecsTemplateRefusals(t, manifest).map((x) => x.detail);
    expect(details[0]).toBe("the template does not start the event lane with the workload");
  });

  it.each(["Egress", "Lane", "Preview"])("refuses a template without the %s task's health check", (id) => {
    const t = template();
    const props = resources(t)[`${id}TaskDefinition`]?.Properties as Record<string, unknown>;
    const [container] = props.ContainerDefinitions as [Record<string, unknown>];
    expect(container.HealthCheck).toBeDefined();
    delete container.HealthCheck;
    expect(ecsTemplateRefusals(t, manifest)).toEqual([
      { code: "GATE_MANIFEST_DISAGREES", detail: `${id}TaskDefinition: it differs from the manifest's render` },
    ]);
  });

  it.each(["Console", "Egress"])("refuses the %s service with the rollout v0.1.0 gave it", (id) => {
    const t = template();
    const service = resources(t)[`${id}Service`]?.Properties as Record<string, unknown>;
    const old = resources(v010EcsTemplate())[`${id}Service`]?.Properties as Record<string, unknown>;
    expect(service.DeploymentConfiguration).not.toEqual(old.DeploymentConfiguration);
    service.DeploymentConfiguration = old.DeploymentConfiguration;
    expect(ecsTemplateRefusals(t, manifest)).toEqual([
      { code: "GATE_MANIFEST_DISAGREES", detail: `${id}Service: it is not the render's` },
    ]);
  });

  it("holds one render only: the v0.1.0 template is that release's gate's to accept, not this one's", () => {
    expect(ecsTemplateRefusals(v010EcsTemplate(), manifest).map((r) => r.detail)).toEqual([
      "ConsoleService: it is not the render's",
      "ConsoleTaskDefinition: it differs from the manifest's render",
      "EgressService: it is not the render's",
      "EgressTaskDefinition: it differs from the manifest's render",
      "LaneTaskDefinition: it differs from the manifest's render",
      "PreviewTaskDefinition: its command is not the manifest's; its task size is not the manifest's",
    ]);
  });

  it("refuses an environment variable the manifest does not set, by name", () => {
    const t = template();
    (consoleContainer(t).Environment as unknown[]).push({ Name: "WARDEN_EXTRA", Value: "1" });
    expect(ecsTemplateRefusals(t, manifest)).toEqual([
      {
        code: "GATE_MANIFEST_DISAGREES",
        detail: "ConsoleTaskDefinition: it sets WARDEN_EXTRA, which the manifest does not",
      },
    ]);
  });

  it("refuses an image by another digest, another command and another task size", () => {
    const t = template();
    const c = consoleContainer(t);
    c.Image = `111111111111.dkr.ecr.eu-central-1.amazonaws.com/wardensec/abcdefgh/wardensec@${digest("d")}`;
    (c.Command as string[]).push("--debug");
    (resources(t).ConsoleTaskDefinition?.Properties as Record<string, unknown>).Memory = "8192";
    const [only, ...rest] = ecsTemplateRefusals(t, manifest);
    expect(rest).toEqual([]);
    expect(only?.detail).toBe(
      "ConsoleTaskDefinition: its image is not the release image by digest; its command is not the manifest's; its task size is not the manifest's",
    );
  });

  it("refuses a task definition, role or function the manifest does not render, and a rendered one missing", () => {
    const t = template();
    const r = resources(t);
    r.ExtraTask = { ...(r.ConsoleTaskDefinition as Record<string, unknown>) };
    r.ExtraRole = { Type: "AWS::IAM::Role", Properties: {} };
    delete r.ScannerSchedule;
    expect(ecsTemplateRefusals(t, manifest).map((x) => x.detail)).toEqual([
      "ScannerSchedule: the template lacks what the signed manifest renders",
      "ExtraRole: a resource the signed manifest does not render, and not part of the network",
      "ExtraTask: a resource the signed manifest does not render, and not part of the network",
    ]);
  });

  it("refuses when the manifest itself does not render", () => {
    const doc = JSON.parse(manifest) as { variants: unknown[] };
    doc.variants = doc.variants.slice(0, 1);
    expect(ecsTemplateRefusals(template(), JSON.stringify(doc))).toEqual([
      {
        code: "GATE_MANIFEST_DISAGREES",
        detail: "the release's ECS workload manifest does not render: expected the standard and small variants only",
      },
    ]);
  });
});

describe("a plan's own values", () => {
  const on = { Workload: "on" } as const;

  it("refuses a tampered manifest before it writes anything, with Workload on or off", async () => {
    for (const requested of [on, { Workload: "off" }]) {
      const d = new Docs();
      const out = await runtimeFacts(d.ports(tampered), releaseOf(tampered), template(), requested);
      expect(out).toEqual({
        ok: false,
        proof: { kind: "mismatch", read: "release format", expected: "present", observed: "absent" },
        refusals: [
          {
            code: "GATE_RELEASE_UNSIGNED",
            detail: "the release's ECS workload manifest is missing, or is not the one its signed chart and image give",
          },
        ],
      });
      expect(d.put.size).toBe(0);
    }
    // A chart that is not the release's signed archive is refused the same way.
    const d = new Docs();
    expect((await runtimeFacts(d.ports(tampered), releaseOf(tgz), template(), on)).ok).toBe(false);
    expect(d.put.size).toBe(0);
  });

  it("refuses a template with an extra environment variable before it writes anything", async () => {
    const t = template();
    (consoleContainer(t).Environment as unknown[]).push({ Name: "WARDEN_EXTRA", Value: "1" });
    const d = new Docs();
    const out = await runtimeFacts(d.ports(), releaseOf(tgz), t, on);
    expect(out.ok).toBe(false);
    if (!out.ok) expect(out.refusals.map((r) => r.code)).toEqual(["GATE_MANIFEST_DISAGREES"]);
    expect(d.put.size).toBe(0);
  });

  it("refuses a request for another image digest before it writes anything", async () => {
    const d = new Docs();
    const out = await runtimeFacts(d.ports(), releaseOf(tgz), template(), { ...on, ImageDigest: digest("d") });
    expect(out).toEqual({
      ok: false,
      refusals: [
        {
          code: "GATE_MANIFEST_DISAGREES",
          detail: "ImageDigest: the request names another image than the verified release's",
        },
      ],
    });
    expect(d.put.size).toBe(0);
  });

  it("sets nothing with Workload off, the manifest checked all the same", async () => {
    const d = new Docs();
    expect(await runtimeFacts(d.ports(), releaseOf(tgz), template(), { Workload: "off" })).toEqual({
      ok: true,
      values: {},
    });
    expect(d.put.size).toBe(0);
  });

  it.each(["S3PrefixListId", "ZoneB", null] as const)(
    "holds the single read used for publication when %s changes",
    async (change) => {
      const d = new Docs();
      const parameter = {
        stack: "gate",
        name: "S3PrefixListId",
        class: "keeper" as const,
        shown: null,
        value_sha256: sha("pl-01234567"),
      };
      const before = {
        ...documentEnv(),
        params: [parameter],
      };
      const reviewed = runtimeInputs(before, IMAGE.index);
      if (!reviewed.ok) throw new Error(reviewed.detail);
      const held = describedRuntime(before);
      const snapshot = held.runtimeStack;
      if (!snapshot) throw new Error("the fixture has no runtime stack");
      const params = [...snapshot.stack.parameters, { key: "ZoneB", value: "euc1-az2" }];
      const publication = runtimePublication(
        before.params,
        Object.fromEntries(params.map(({ key, value }) => [key, value ?? ""])),
        reviewed,
      );
      if (change === "S3PrefixListId") parameter.value_sha256 = sha("pl-01234568");
      if (change === "ZoneB") params[params.length - 1] = { key: "ZoneB", value: "euc1-az3" };
      const observedEnv = { ...held, runtimeStack: { ...snapshot, stack: { ...snapshot.stack, parameters: params } } };
      let observed = 0;
      const outcome = await runtimeFacts(
        {
          ...d.ports(tgz, () => {
            observed += 1;
            return observedEnv;
          }),
          publication,
          publicationBucket: `wardensec-release-${before.context.accountId}-${before.outputs.base?.InstallId}`,
        },
        releaseOf(tgz),
        template(),
        on,
      );
      expect(observed).toBe(1);
      if (change === null) {
        expect(outcome.ok).toBe(true);
        expect(d.put.size).toBe(5);
      } else {
        expect(outcome).toEqual({
          ok: false,
          refusals: [
            {
              code: "GATE_PLAN_STALE",
              detail: `Runtime source ${change === "ZoneB" ? "runtime" : "gate"}.${change} differs from the approved plan.`,
            },
          ],
        });
        expect(d.put.size).toBe(0);
      }
    },
  );

  it("pins only the install's full staged secret ARN and leaves revocable hosts out of the static task", () => {
    const env = documentEnv();
    env.outputs.hub = { ...env.outputs.hub, WebhookHosts: "send.example.test", FlowLogsEnabled: "on" };
    const result = runtimeInputs(env, IMAGE.index);
    if (!result.ok) throw new Error(result.detail);
    const arn = env.outputs.hub.PushStagedSecretArn;
    expect(result.values.PushStagedSecretArn).toBe(arn);
    const pinned = result.documents.find((d) => d.versionParameter === "EgressConfigVersion");
    expect(pinned).toBeDefined();
    expect(new TextDecoder().decode(pinned?.bytes)).not.toContain("send.example.test");
    expect(new TextDecoder().decode(pinned?.bytes)).not.toContain("athena.");
    for (const bad of [
      "",
      arn?.slice(0, -7),
      arn?.replace("abcdefgh", "aaaabbbb"),
      arn?.replace("push-staged", "scanner"),
    ]) {
      env.outputs.hub = { ...env.outputs.hub, PushStagedSecretArn: bad ?? "" };
      expect(runtimeInputs(env, IMAGE.index).ok).toBe(false);
    }
  });

  it("writes each document once at its sha256 and passes key, version and sha256; the rest from the chart's sources", async () => {
    const d = new Docs();
    const out = await runtimeFacts(d.ports(), releaseOf(tgz), template(), on);
    if (!out.ok) throw new Error(JSON.stringify(out.refusals));
    const v = out.values;
    expect(Object.keys(v).sort()).toEqual([...RUNTIME_GATE_PARAMS].sort());
    expect(d.put.size).toBe(5);
    for (const [shaName, versionName] of [
      ["ConfigSha256", "ConfigVersion"],
      ["LogConfigSha256", "LogConfigVersion"],
      ["EgressConfigSha256", "EgressConfigVersion"],
    ] as const) {
      const key = runtimeDocKey(v[shaName] as string);
      const bytes = d.put.get(key);
      if (bytes === undefined) throw new Error(`${key} was not written`);
      // The bytes the task fetches hash to what the plan passes.
      expect(sha(bytes)).toBe(v[shaName]);
      expect(v[versionName]).toBe(`v-${key.slice(-8)}`);
    }
    const config = WardenConfig.parse(
      parseYaml(Buffer.from(d.put.get(runtimeDocKey(v.ConfigSha256 as string)) ?? []).toString()),
    );
    expect(config.kubernetes.enabled).toBe(false);
    expect(config.namespace).toBe("wardensec");
    expect(v).toMatchObject({
      ImageDigest: IMAGE.index,
      ReleaseSha256: RELEASE_SHA,
      ReleaseVersion: "1.4.2",
      ReleaseSeq: "15",
      KernelSha256: "f".repeat(64),
      LogSuspended: "false",
      ConsoleTargetGroupArn: expect.stringMatching(/:targetgroup\/wardensec-edge-con\//),
    });
    expect(v.EgressConfigSha16).toMatch(/^[0-9a-f]{16}$/);
    const snapshot = JSON.parse(v.InstallParams as string);
    const founder = JSON.parse(v.FounderEmail as string);
    expect(founder.sha256).toBe(sha(d.put.get(founder.key) as Uint8Array));
    expect(Buffer.from(d.put.get(founder.key) ?? []).toString()).toBe("owner@example.com");
    expect(snapshot.sha256).toBe(sha(d.put.get(snapshot.key) as Uint8Array));
    expect(JSON.parse(Buffer.from(d.put.get(snapshot.key) ?? []).toString())).toEqual(expect.any(Array));
    // A second plan of the same reads writes nothing new and gives the same values.
    const again = await runtimeFacts(d.ports(), releaseOf(tgz), template(), { ...on, ...v });
    expect(again).toEqual(out);
    expect(d.put.size).toBe(5);
  });

  const fields = [
    "alb_arn",
    "tg_console_arn",
    "tg_signer_arn",
    "user_pool_id",
    "client_id",
    "cognito_domain",
    "edge_subnet_cidrs",
    "setup_secret_name",
  ] as const;
  describe.each(fields)("when console.edge.%s is invalid", (field) => {
    it.each([
      ["absent", undefined],
      ["empty", ""],
      ["misshapen", "untrusted input"],
    ])("names the %s field and its expected shape before writing any document", async (_case, invalid) => {
      const env = ecsEnv();
      env.outputs.edge = { ValuesForRender: JSON.stringify({ ...ecsValuesForRender, [field]: invalid }) };
      const d = new Docs();
      const out = await runtimeFacts(
        d.ports(tgz, () => env),
        releaseOf(tgz),
        template(),
        on,
      );
      if (out.ok) throw new Error("accepted invalid edge output");
      expect(out.refusals).toEqual([
        { code: "GATE_PARAM_NOT_READ", detail: expect.stringContaining(`console.edge.${field}: expected `) },
      ]);
      expect(out.refusals[0]?.detail).not.toContain("untrusted input");
      expect(d.put.size).toBe(0);
    });
  });

  it.each([
    ["alb_arn", ecsValuesForRender.alb_arn.replace(ecsValuesForRender.account, "222222222222")],
    ["tg_console_arn", ecsValuesForRender.tg_console_arn.replace(ecsValuesForRender.region, "us-west-2")],
    ["tg_signer_arn", ecsValuesForRender.tg_console_arn],
    ["user_pool_id", "us-west-2_Example"],
    ["cognito_domain", ecsValuesForRender.cognito_domain.replace(ecsValuesForRender.region, "us-west-2")],
    ["setup_secret_name", "wardensec/bcdefghi/bootstrap-operator"],
  ])("refuses a well-formed %s belonging elsewhere", (field, value) => {
    const env = documentEnv();
    env.outputs.edge = { ValuesForRender: JSON.stringify({ ...ecsValuesForRender, [field]: value }) };
    expect(gateRuntimeDocs(env)).toEqual({
      ok: false,
      reasons: [expect.stringContaining(`console.edge.${field}: expected `)],
    });
  });

  it("holds the edge subnets to the ones the installed network reserved", async () => {
    const source = documentEnv();
    source.outputs.runtime = { EdgeSubnetCidrs: "10.0.0.0/26,10.0.1.0/26" };
    const docs = new Docs();
    const result = await runtimeFacts(
      docs.ports(tgz, () => describedRuntime(source)),
      releaseOf(tgz),
      template(),
      on,
    );
    expect(result).toMatchObject({
      ok: false,
      refusals: [{ detail: expect.stringContaining("console.edge.edge_subnet_cidrs: expected ") }],
    });
    expect(docs.put.size).toBe(0);
  });

  it("refuses a request that names another value the install service sets itself", async () => {
    const d = new Docs();
    const out = await runtimeFacts(d.ports(), releaseOf(tgz), template(), {
      ...on,
      FounderEmail: "someone@example.com",
      ConsoleTargetGroupArn: "",
    });
    expect(out).toEqual({
      ok: false,
      refusals: [
        {
          code: "GATE_REQUEST_INVALID",
          detail: "ConsoleTargetGroupArn is the install service's own value on ECS; the request names another",
        },
        {
          code: "GATE_REQUEST_INVALID",
          detail: "FounderEmail is the install service's own value on ECS; the request names another",
        },
      ],
    });
  });

  it("refuses with every unread input named when the documents cannot be built", async () => {
    const d = new Docs();
    const env = () => {
      const e = ecsEnv();
      delete (e.outputs.hub as Record<string, string>).StateBucketName;
      return e;
    };
    const out = await runtimeFacts(d.ports(tgz, env), releaseOf(tgz), template(), on);
    expect(out.ok).toBe(false);
    if (!out.ok) expect(out.refusals[0]).toMatchObject({ code: "GATE_PARAM_NOT_READ" });
    if (!out.ok) expect(out.refusals[0]?.detail).toContain("not read: output hub StateBucketName");
    expect(d.put.size).toBe(0);
  });
});

// ---- the readback -----------------------------------------------------------------------------------------------

const ARN = (family: string, rev: number) => `arn:aws:ecs:eu-central-1:111111111111:task-definition/${family}:${rev}`;
const TASK = (n: string) => `arn:aws:ecs:eu-central-1:111111111111:task/wardensec/${n.repeat(32)}`;
const IMAGE_REF = (d: string) => `111111111111.dkr.ecr.eu-central-1.amazonaws.com/wardensec/abcdefgh/wardensec@${d}`;
const FAMILIES = ["scanner", "lane", "preview", "console", "egress"] as const;
const EXPECT: RuntimeExpected = {
  imageDigest: IMAGE.index,
  releaseDigests: [IMAGE.index, IMAGE.platforms["linux/amd64"].manifest, IMAGE.platforms["linux/arm64"].manifest],
};

class Cluster {
  stack = new Map<string, string>(
    FAMILIES.map((f) => [`${f[0]?.toUpperCase()}${f.slice(1)}TaskDefinition`, ARN(`wardensec-${f}`, 3)]),
  );
  newest = new Map<string, number>(FAMILIES.map((f) => [`wardensec-${f}`, 3]));
  images = new Map<string, string>();
  services: EcsServiceRead[] = (["lane", "preview", "console", "egress"] as const).map((f) => ({
    name: `wardensec-${f}`,
    status: "ACTIVE",
    taskDefinition: ARN(`wardensec-${f}`, 3),
    deployments: [{ status: "PRIMARY", taskDefinition: ARN(`wardensec-${f}`, 3) }],
  }));
  tasks: EcsTaskRead[] = [
    { arn: TASK("1"), taskDefinitionArn: ARN("wardensec-console", 3), lastStatus: "RUNNING", digests: [IMAGE.index] },
    {
      arn: TASK("2"),
      taskDefinitionArn: ARN("wardensec-scanner", 3),
      lastStatus: "RUNNING",
      digests: [IMAGE.platforms["linux/amd64"].manifest],
    },
  ];
  failing: string | null = null;
  readonly calls: string[] = [];
  ports() {
    const ecs: EcsReadClient = {
      listTasks: async (c, token, desired) => {
        await Promise.resolve();
        this.calls.push(`ListTasks ${c} ${desired}`);
        if (this.failing === "ListTasks") throw new Error("denied");
        return { items: this.tasks.map((t) => t.arn), next: token === null ? null : null };
      },
      describeTasks: async (_c, arns) => this.tasks.filter((t) => arns.includes(t.arn)),
      describeServices: async (c, names) => {
        await Promise.resolve();
        this.calls.push(`DescribeServices ${c} ${names.join(",")}`);
        return this.services.filter((s) => names.includes(s.name));
      },
      describeTaskDefinition: async (name) => {
        await Promise.resolve();
        const family = name.replace(/^.*task-definition\//, "").split(":")[0] as string;
        const rev =
          name.includes(":") && name.includes("task-definition/")
            ? Number(name.split(":").pop())
            : (this.newest.get(family) ?? 0);
        return {
          arn: ARN(family, rev),
          family,
          revision: rev,
          status: "ACTIVE",
          images: [this.images.get(`${family}:${rev}`) ?? IMAGE_REF(IMAGE.index)],
        };
      },
    };
    return {
      stackTaskDefinition: async (id: string) => {
        await Promise.resolve();
        if (this.failing === "stack") throw new Error("denied");
        return this.stack.get(id) ?? null;
      },
      ecs,
    };
  }
}

describe("the readback", () => {
  it.each(["PROVISIONING", "PENDING", "ACTIVATING", "RUNNING", "DEACTIVATING", "STOPPING", "DEPROVISIONING"])(
    "checks the outgoing scanner definition while %s",
    async (lastStatus) => {
      const c = new Cluster();
      const previous = digest("d");
      const manifest = digest("e");
      const expected = { ...EXPECT, previousReleaseDigests: [previous, manifest] };
      c.images.set("wardensec-scanner:2", IMAGE_REF(previous));
      c.tasks.push({
        arn: TASK("4"),
        taskDefinitionArn: ARN("wardensec-scanner", 2),
        lastStatus,
        digests: lastStatus === "RUNNING" ? [manifest] : [null],
      });
      expect(await runtimeReadback(c.ports(), expected)).toEqual({ drift: [], notRead: [] });
      expect((await runtimeReadback(c.ports(), EXPECT)).drift.join(" ")).toContain("4".repeat(32));
      c.images.set("wardensec-scanner:2", IMAGE_REF(digest("f")));
      expect((await runtimeReadback(c.ports(), expected)).drift.join(" ")).toContain("4".repeat(32));
    },
  );

  it("finds nothing when the cluster runs exactly what the stack holds, and reads only cluster wardensec", async () => {
    const c = new Cluster();
    expect(await runtimeReadback(c.ports(), EXPECT)).toEqual({ drift: [], notRead: [] });
    expect(c.calls).toEqual([
      "DescribeServices wardensec wardensec-lane,wardensec-preview,wardensec-console,wardensec-egress",
      "ListTasks wardensec RUNNING",
      "ListTasks wardensec STOPPED",
    ]);
  });

  it("reports all missing task definitions for an enabled stack", async () => {
    const c = new Cluster();
    c.stack.clear();
    expect(await runtimeReadback(c.ports(), EXPECT)).toEqual({
      drift: [],
      notRead: ["Scanner", "Lane", "Preview", "Console", "Egress"].map(
        (name) => `the ECS stack's ${name}TaskDefinition`,
      ),
    });
    expect(c.calls).toEqual([]);
  });

  it("shows a revision registered outside the install service as drift", async () => {
    const c = new Cluster();
    c.newest.set("wardensec-scanner", 4);
    expect((await runtimeReadback(c.ports(), EXPECT)).drift).toEqual([
      "wardensec-scanner: revision 4 is registered after the stack's revision 3, outside the install service",
    ]);
  });

  it("shows a service, a deployment or a task on another task definition as drift", async () => {
    const c = new Cluster();
    const lane = c.services.find((s) => s.name === "wardensec-lane") as EcsServiceRead;
    c.services = c.services.map((s) =>
      s === lane
        ? {
            ...s,
            taskDefinition: ARN("wardensec-lane", 5),
            deployments: [{ status: "PRIMARY", taskDefinition: ARN("wardensec-lane", 5) }],
          }
        : s,
    );
    c.tasks.push({ arn: TASK("3"), taskDefinitionArn: ARN("miner", 1), lastStatus: "RUNNING", digests: [] });
    expect((await runtimeReadback(c.ports(), EXPECT)).drift).toEqual([
      "wardensec-lane: the service runs revision 5, not the stack's 3",
      "wardensec-lane: a deployment runs revision 5, not the stack's 3",
      `task ${"3".repeat(32)} runs miner:1, which the stack does not hold`,
    ]);
  });

  it("allows the earlier revision of a rollout the stack started, and nothing newer", async () => {
    const c = new Cluster();
    c.services = c.services.map((s) =>
      s.name === "wardensec-console"
        ? { ...s, deployments: [...s.deployments, { status: "ACTIVE", taskDefinition: ARN("wardensec-console", 2) }] }
        : s,
    );
    c.tasks.push({
      arn: TASK("4"),
      taskDefinitionArn: ARN("wardensec-console", 2),
      lastStatus: "RUNNING",
      digests: [IMAGE.index],
    });
    expect(await runtimeReadback(c.ports(), EXPECT)).toEqual({ drift: [], notRead: [] });
    c.tasks[2] = { ...(c.tasks[2] as EcsTaskRead), digests: [] };
    expect(await runtimeReadback(c.ports(), EXPECT)).toEqual({
      drift: [],
      notRead: [`every container image digest for running task ${"4".repeat(32)}`],
    });
  });

  it("limits outgoing digests to draining scans and the active previous service deployment", async () => {
    const c = new Cluster();
    const previous = digest("d");
    const manifest = digest("e");
    const expected = { ...EXPECT, previousReleaseDigests: [previous, manifest] };
    const old = ARN("wardensec-console", 2);
    c.services = c.services.map((s) =>
      s.name === "wardensec-console"
        ? { ...s, deployments: [...s.deployments, { status: "ACTIVE", taskDefinition: old }] }
        : s,
    );
    c.images.set("wardensec-scanner:2", IMAGE_REF(previous));
    c.tasks.push(
      { arn: TASK("3"), taskDefinitionArn: old, lastStatus: "RUNNING", digests: [manifest] },
      { arn: TASK("4"), taskDefinitionArn: ARN("wardensec-scanner", 2), lastStatus: "RUNNING", digests: [manifest] },
    );
    expect(await runtimeReadback(c.ports(), expected)).toEqual({ drift: [], notRead: [] });
    expect((await runtimeReadback(c.ports(), EXPECT)).drift.length).toBeGreaterThan(0);
    c.images.set("wardensec-scanner:2", IMAGE_REF(digest("f")));
    c.tasks[0] = { ...(c.tasks[0] as EcsTaskRead), digests: [previous] };
    c.tasks.push({
      arn: TASK("5"),
      taskDefinitionArn: ARN("wardensec-lane", 2),
      lastStatus: "RUNNING",
      digests: [previous],
    });
    const drift = (await runtimeReadback(c.ports(), expected)).drift.join(" ");
    for (const id of ["1", "4", "5"]) expect(drift).toContain(id.repeat(32));
  });

  it("shows an image that is not the stack's or the release's as drift", async () => {
    const c = new Cluster();
    c.images.set("wardensec-egress:3", IMAGE_REF(digest("d")));
    c.tasks[0] = { ...(c.tasks[0] as EcsTaskRead), digests: [digest("d")] };
    expect((await runtimeReadback(c.ports(), EXPECT)).drift).toEqual([
      "wardensec-egress:3: its image is not the stack's image digest",
      `task ${"1".repeat(32)} runs an image the release does not name`,
    ]);
    expect((await runtimeReadback(c.ports(), { ...EXPECT, imageDigest: digest("d") })).drift[0]).toBe(
      "the ECS stack's image digest is not the verified release's image",
    );
  });

  it("says what it could not read, and an unread readback is never clean", async () => {
    const c = new Cluster();
    c.failing = "ListTasks";
    const r = await runtimeReadback(c.ports(), EXPECT);
    expect(r.notRead).toEqual(["the cluster's tasks"]);
    c.failing = "stack";
    expect((await runtimeReadback(c.ports(), EXPECT)).notRead).toContain("the ECS stack's ScannerTaskDefinition");
    expect(readbackIssues(r)).toEqual([
      { code: "GATE_PARAM_NOT_READ", detail: "ECS tasks on runtime: could not check the cluster's tasks" },
    ]);
    expect(readbackIssues({ drift: ["x"], notRead: [] })).toEqual([
      { code: "GATE_DRIFT", detail: "ECS tasks on runtime: drift: x" },
    ]);
  });
});

describe("the ECS stack's place among the stacks", () => {
  it("plans the ECS stack only on ECS hosting, and the cluster stack only on EKS, before genesis and after", () => {
    expect(preGenesisStacks(false)).toEqual(PRE_GENESIS_STACKS);
    expect(preGenesisStacks(true)).toEqual(["hub", "hubGlobal", "gate", "address", "edge", "runtime"]);
    expect(hostingRefusal("runtime", false)?.code).toBe("GATE_OP_UNAVAILABLE");
    expect(hostingRefusal("cluster", true)?.code).toBe("GATE_OP_UNAVAILABLE");
    expect([hostingRefusal("runtime", true), hostingRefusal("cluster", false), hostingRefusal("hub", true)]).toEqual([
      null,
      null,
      null,
    ]);
  });
});

describe("the documents' store", () => {
  const KEY = runtimeDocKey("a".repeat(64));
  const bytes = new TextEncoder().encode("v: 1\n");
  const s3 = (o: { put: "put" | "exists"; version: string | null; held?: Uint8Array }) => {
    const calls: string[] = [];
    return {
      calls,
      port: runtimeDocStore(
        {
          putObjectIfAbsent: async (_b, key) => {
            await Promise.resolve();
            calls.push(`put ${key}`);
            return o.put === "put"
              ? { ok: true, versionId: o.version, etag: null, date: null }
              : { ok: false, reason: "exists", date: null };
          },
          getObject: async (_b, key) => {
            await Promise.resolve();
            calls.push(`get ${key}`);
            return { body: Buffer.from(o.held ?? bytes), versionId: o.version } as Awaited<
              ReturnType<Parameters<typeof runtimeDocStore>[0]["getObject"]>
            >;
          },
        },
        "wardensec-release-111111111111-abcdefgh",
      ),
    };
  };

  it("writes once and names the version written, or the version that already holds the same bytes", async () => {
    const first = s3({ put: "put", version: "v1" });
    expect(await first.port(KEY, bytes)).toEqual({ version: "v1" });
    expect(first.calls).toEqual([`put ${KEY}`]);
    const again = s3({ put: "exists", version: "v1" });
    expect(await again.port(KEY, bytes)).toEqual({ version: "v1" });
    expect(again.calls).toEqual([`put ${KEY}`, `get ${KEY}`]);
  });

  it("refuses other bytes at the key, and a write with no version", async () => {
    expect(
      await s3({ put: "exists", version: "v1", held: new TextEncoder().encode("v: 2\n") }).port(KEY, bytes),
    ).toEqual({
      code: "GATE_FOLD_DEGRADED",
      detail: `${KEY} holds bytes the install service did not write`,
    });
    expect(await s3({ put: "put", version: null }).port(KEY, bytes)).toEqual({
      code: "GATE_PARAM_NOT_READ",
      detail: `not read: the object version of ${KEY}`,
    });
  });
});

describe("the sweep's readback of the ECS stack", () => {
  const live = { Workload: "on", ReleaseSha256: RELEASE_SHA, ImageDigest: IMAGE.index };
  const deps = (o: { live?: Record<string, string> | null; release?: boolean; cluster?: Cluster } = {}) => ({
    live: async () => (o.live === undefined ? live : o.live),
    release: async () => (o.release === false ? null : releaseOf(tgz)),
    ports: (o.cluster ?? new Cluster()).ports(),
  });

  it("sweeps a measured rollback against the restored stack and the failing release's outgoing tasks", async () => {
    const failed = "d".repeat(64);
    const rollback = {
      phase: "rolling_back" as const,
      record_sha256: "e".repeat(64),
      previous_proven: true as const,
      release_sha256: RELEASE_SHA,
      previous_sha256: null,
      rolled_back_from: failed,
      code: null,
      kube_plan_sha256: null,
      since_ms: 1,
    };
    const result = runtimeReadbackReleases(failed, rollback);
    expect(result).toEqual({ current: RELEASE_SHA, previous: failed });
    expect(await stackReadbackIssues(deps(), result.current)).toEqual([]);
    expect(runtimeReadbackReleases(failed, { ...rollback, previous_proven: undefined })).toEqual({
      current: failed,
      previous: null,
    });
    expect(runtimeReadbackReleases("f".repeat(64), rollback)).toEqual({ current: "f".repeat(64), previous: null });
    expect(
      runtimeReadbackReleases(failed, {
        ...rollback,
        phase: "watching",
        release_sha256: failed,
        previous_sha256: RELEASE_SHA,
        rolled_back_from: null,
      }),
    ).toEqual({ current: failed, previous: RELEASE_SHA });
  });

  it("reads nothing back with no ECS stack or with Workload off", async () => {
    const c = new Cluster();
    expect(await stackReadbackIssues(deps({ live: null, cluster: c }), null)).toEqual([]);
    expect(await stackReadbackIssues(deps({ live: { ...live, Workload: "off" }, cluster: c }), null)).toEqual([]);
    expect(c.calls).toEqual([]);
  });

  it("is clean when the cluster runs the stack's revisions of the release it names", async () => {
    expect(await stackReadbackIssues(deps(), null)).toEqual([]);
    expect(await stackReadbackIssues(deps(), RELEASE_SHA)).toEqual([]);
  });

  it("says drift for a revision registered outside the install service, and for a stack on another release", async () => {
    const c = new Cluster();
    c.newest.set("wardensec-console", 9);
    expect(await stackReadbackIssues(deps({ cluster: c }), null)).toEqual([
      {
        code: "GATE_DRIFT",
        detail:
          "ECS tasks on runtime: drift: wardensec-console: revision 9 is registered after the stack's revision 3, outside the install service",
      },
    ]);
    expect(await stackReadbackIssues(deps(), "d".repeat(64))).toEqual([
      {
        code: "GATE_DRIFT",
        detail: "ECS tasks on runtime: drift: the ECS stack runs another release than the adopted one",
      },
    ]);
  });

  it("says not read when the release the stack names cannot be verified", async () => {
    expect(await stackReadbackIssues(deps({ release: false }), null)).toEqual([
      {
        code: "GATE_PARAM_NOT_READ",
        detail: "ECS tasks on runtime: could not check the verified release the ECS stack names",
      },
    ]);
  });
});

describe("the ECS documents", () => {
  it("are written only for ECS hosting, with no cluster to watch and no node group", () => {
    expect(gateRuntimeDocs(fullEnv())).toEqual({ ok: false, reasons: ["refused: ECS documents for EKS hosting"] });
    const d = gateRuntimeDocs(documentEnv());
    if (!d.ok) throw new Error(d.reasons.join("; "));
    for (const text of [d.docs.config["config.yaml"], d.docs.logConfig["config.yaml"]]) {
      const c = WardenConfig.parse(parseYaml(text as string));
      expect([c.kubernetes.enabled, c.workload.dedicated_node]).toEqual([false, false]);
    }
  });

  it("leave off the allowlist every host the tasks reach direct, through their own endpoints and S3's gateway", () => {
    const d = gateRuntimeDocs(documentEnv());
    if (!d.ok) throw new Error(d.reasons.join("; "));
    const allowlist = Object.values(d.docs.egressConfig)[0] as string;
    const region = ecsEnv().context.region;
    expect(allowlist).toContain(`sts.${region}.amazonaws.com`);
    for (const host of ecsDirectHosts(region)) expect(allowlist, host).not.toContain(`"${host}"`);
    // The EKS documents still list them: there NO_PROXY carries only what the hub's endpoints answer.
    const eks = gateDocs(fullEnv());
    if (!eks.ok) throw new Error(eks.reasons.join("; "));
    expect(Object.values(eks.docs.egressConfig)[0]).toContain(`"api.ecr.${region}.amazonaws.com"`);
  });
});

it("review proof: a projected runtime output cannot authorize ECS document writes", async () => {
  const env = ecsEnv();
  env.outputs.runtime = { EdgeSubnetCidrs: ecsValuesForRender.edge_subnet_cidrs.join(",") };
  const docs = new Docs();
  const result = await runtimeFacts(
    docs.ports(tgz, () => env),
    releaseOf(tgz),
    template(),
    { Workload: "on" },
  );
  expect(result).toMatchObject({
    ok: false,
    refusals: [{ code: "GATE_PARAM_NOT_READ", detail: expect.stringContaining("wardensec-ecs") }],
  });
  expect(docs.put.size).toBe(0);
});
