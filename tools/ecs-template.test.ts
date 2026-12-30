// biome-ignore lint/style/noRestrictedImports: test only, the health checks are lines ECS starts as a node process.
import { execFile } from "node:child_process";
import { readFileSync, utimesSync, writeFileSync } from "node:fs";
import { type AddressInfo, createServer } from "node:net";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { EGRESS_LISTEN_PORT } from "../src/egress/config.js";
import { s3EndpointPolicy } from "../src/install/s3-endpoint-policy.js";
import { judgeS3EndpointPolicy } from "../src/install/s3-path.js";
import { ECS_HEALTH_BEAT_MS, ECS_HEALTH_FILE, ECS_HEALTH_STALE_MS } from "../src/runtime/ecs-paths.js";
import {
  ECS_BOOT_GRANTS,
  ECS_ENDPOINT_IDS,
  ECS_ENV_DROPPED,
  ECS_ENV_KEPT,
  ECS_ENV_PARAMETERS,
  ECS_INTERFACE_ENDPOINTS,
  ECS_NAMESPACE,
  ECS_NO_PROXY_SUB,
  ECS_PROXY_HOST,
  ECS_REWRITES,
  ECS_TASK_EGRESS,
  ECS_TASK_TRUST_STATEMENTS,
  ecsTaskSizes,
  ecsWorkloadResources,
  fargateSize,
} from "../src/runtime/ecs-workload-render.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { constrainedFields, fieldIssues } from "./aws-constraints.js";
import {
  type CfnObject,
  type CfnValue,
  evaluateConditions,
  iamSize,
  type NormaliseMap,
  normalise,
  parseTemplate,
} from "./cfn.js";
import {
  chartManifest,
  ECS_TEMPLATE_FILE,
  ecsTemplateIssues,
  type PLACEHOLDER_IMAGE,
  ROOT,
  renderBlocks,
  withBlocks,
} from "./ecs-template.js";
import { planFromTemplate } from "./plan.js";
import { evaluate, type Policy } from "./policy-eval.js";
import { shippedTemplate } from "./release/shipped.js";

const text = readFileSync(resolve(ROOT, ECS_TEMPLATE_FILE), "utf8");
const template = parseTemplate(text);
const resources = template.Resources as Record<string, CfnObject>;
const props = (id: string) => (resources[id]?.Properties ?? {}) as CfnObject;
const ofType = (type: string) => Object.entries(resources).filter(([, r]) => r.Type === type);
const manifest = chartManifest();

const ACCOUNT = "111122223333";
const REGION = "eu-central-1";
const INSTALL = "abcd2345";
const CLUSTER = `arn:aws:ecs:${REGION}:${ACCOUNT}:cluster/wardensec`;
const arnOf = (role: string) => `arn:aws:iam::${ACCOUNT}:role/${role}`;

function mapFor(over: Record<string, string> = {}): NormaliseMap {
  const refs: Record<string, string> = {};
  for (const [name, p] of Object.entries(template.Parameters as Record<string, CfnObject>))
    refs[name] = String(p.Default ?? `<${name}>`);
  Object.assign(refs, {
    ReleaseBucket: `wardensec-release-${ACCOUNT}-${INSTALL}`,
    InstallId: INSTALL,
    Workload: "on",
    ...over,
  });
  for (const id of Object.keys(resources)) refs[id] ??= `<${id}>`;
  const base = {
    pseudo: {
      "AWS::Partition": "aws",
      "AWS::AccountId": ACCOUNT,
      "AWS::Region": REGION,
      "AWS::URLSuffix": "amazonaws.com",
    },
    refs,
    getAtts: {
      "Cluster.Arn": CLUSTER,
      "ExecRole.Arn": arnOf("Wardensec-Ecs-Exec"),
      "ExecWorkerRole.Arn": arnOf("Wardensec-Ecs-Exec-Worker"),
      "PreviewTaskRole.Arn": arnOf("Wardensec-Ecs-Preview"),
      "ExecScannerRole.Arn": arnOf("Wardensec-Ecs-Exec-Scanner"),
      "EgressTaskRole.Arn": arnOf("Wardensec-Ecs-Egress"),
      "ScheduleRole.Arn": arnOf("Wardensec-Ecs-Schedule"),
      "ProxyDiscovery.Arn": "arn:aws:servicediscovery:<r>",
      "NatAddress.AllocationId": "eipalloc-0",
      "NatAddress.PublicIp": "203.0.113.7",
    },
    conditions: {},
  };
  return { ...base, conditions: evaluateConditions(template, base) };
}
const render = (v: CfnValue, over: Record<string, string> = {}) => normalise(v, mapFor(over));
/** What a stack holds for these parameters: resources whose Condition is off are left out. */
function stack(over: Record<string, string> = {}): Record<string, CfnObject> {
  const conditions = mapFor(over).conditions;
  return Object.fromEntries(
    Object.entries(resources).filter(([, r]) => r.Condition === undefined || conditions[String(r.Condition)]),
  );
}

describe("the generator", () => {
  it("leaves the template exactly as it renders the signed manifest", () => {
    expect(ecsTemplateIssues()).toEqual([]);
  });

  it("notices a hand edit inside a generated block", () => {
    const edited = text.replace("RetentionInDays: 30", "RetentionInDays: 3653");
    expect(withBlocks(edited, renderBlocks(manifest))).not.toBe(edited);
    expect(withBlocks(edited, renderBlocks(manifest))).toBe(text);
  });

  it("renders the same template for any release image, because the digest is a parameter", () => {
    const other = {
      index: `sha256:${"9".repeat(64)}`,
      platforms: {
        "linux/amd64": { manifest: `sha256:${"8".repeat(64)}`, config: `sha256:${"7".repeat(64)}` },
        "linux/arm64": { manifest: `sha256:${"6".repeat(64)}`, config: `sha256:${"5".repeat(64)}` },
      },
    } as typeof PLACEHOLDER_IMAGE;
    const second = chartManifest(ROOT, other);
    expect(second).not.toBe(manifest);
    expect(renderBlocks(second)).toEqual(renderBlocks(manifest));
  });

  it("refuses a manifest it cannot run as signed", () => {
    // biome-ignore lint/suspicious/noExplicitAny: the cases edit the manifest's JSON by path, not by a schema
    type Workload = { name: string; scheduling: Record<string, unknown>; sourcePod: any };
    const pod = (ws: Workload[], name: string) => (ws.find((w) => w.name === name) as Workload).sourcePod;
    const cases: [string, (ws: Workload[]) => void, RegExp][] = [
      ["privileged", (ws) => (pod(ws, "wardensec").containers[0].securityContext.privileged = true), /unprivileged/],
      ["a root user", (ws) => (pod(ws, "wardensec-lane").securityContext.runAsUser = 0), /nonroot/],
      [
        "another image",
        (ws) => (pod(ws, "wardensec-console").containers[0].image = "registry.invalid/x@sha256:00"),
        /release image/,
      ],
      [
        "another proxy",
        (ws) =>
          (pod(ws, "wardensec").containers[0].env.find((e: { name: string }) => e.name === "HTTPS_PROXY").value =
            "http://elsewhere:3128"),
        /unknown proxy/,
      ],
      ["a host path", (ws) => pod(ws, "wardensec-lane").volumes.push({ name: "h", hostPath: { path: "/" } }), /kind/],
      [
        "another secret",
        (ws) => pod(ws, "wardensec-console").volumes.push({ name: "s", secret: { secretName: "x" } }),
        /does not deliver/,
      ],
      ["a sixth workload", (ws) => ws.push({ ...(ws[0] as Workload), name: "wardensec-extra" }), /runs exactly/],
      [
        "an environment variable the render does not know",
        (ws) => pod(ws, "wardensec-console").containers[0].env.push({ name: "WARDEN_SOMETHING", value: "permissive" }),
        /sets WARDEN_SOMETHING, which the render does not know/,
      ],
      [
        "an hourly schedule",
        (ws) => ((ws.find((w) => w.name === "wardensec") as Workload).scheduling.schedule = "0 * * * *"),
        /every n minutes/,
      ],
      [
        "a Job deadline the ECS start does not keep",
        (ws) =>
          ((ws.find((w) => w.name === "wardensec") as Workload).scheduling.job = {
            activeDeadlineSeconds: 7200,
            backoffLimit: 0,
          }),
        /deadline is not the ECS start's 3600 seconds/,
      ],
    ];
    for (const [what, edit, error] of cases) {
      const d = JSON.parse(manifest);
      for (const v of d.variants) edit(v.workloads);
      expect(() => ecsWorkloadResources(JSON.stringify(d)), what).toThrow(error);
    }
    // A footprint that changes anything but a replica count is one the template's two counts do not express.
    const d = JSON.parse(manifest);
    pod(d.variants[1].workloads, "wardensec").hostPID = true;
    expect(() => ecsWorkloadResources(JSON.stringify(d))).toThrow(/small footprint/);
  });

  it("applies exactly the closed list of ECS rewrites", () => {
    expect(ECS_REWRITES).toEqual([
      "image: the release image by digest from the install repository",
      "HTTPS_PROXY: the proxy's name in the private namespace",
      "NO_PROXY: the task credential and metadata address, the endpoint-served hosts and S3 through its gateway",
      "paths: /etc/wardensec* and /var/run/secrets move under /tmp",
      "egress: read and write access to the start's own directory under /tmp, in place of its config mount's read",
      "preview: a 768 MiB heap in a 0.5 vCPU, 2,048 MiB task",
      "install values: AWS_REGION, genesis, log switch and egress digest from stack parameters",
      "dropped: the case-notice writer pins, which need Kubernetes",
      "added: WARDEN_RUNTIME=ecs and WARDEN_INSTALL_ID, which names the release bucket the start reads",
      "config maps: become versioned objects in the release bucket, pinned by key, version and sha256 in WARDEN_ECS_BOOT",
      "scanner secret: injected by the execution role as WARDEN_SCANNER_SECRET, which the start turns into files",
      "decoy registry: injected into the scanner only, with hashed aliases published for the lane",
      "staged push values: injected only into the scanner and written separately from the fingerprint keys",
      "service account token: none, ECS has no Kubernetes API",
      "/tmp: every task gets a task-local bind mount on its read-only root, in place of any emptyDir",
      "health checks: the egress proxy accepts a connection, the lane and preview touched their health file; the console's target group checks it, and the scanner has none",
      "rollout: the console and egress start the new tasks before they stop the old ones; the lane and preview never overlap",
      "console: 110 seconds to finish open answers after a stop",
      "Job deadline: the start's own one-hour exit, which must equal the Job's",
      "CronJob schedule: one schedule with no retries",
    ]);
  });

  it("keeps the manifest's command and environment, rewritten only by that list", () => {
    const parsed = JSON.parse(manifest).variants as {
      size: string;
      workloads: {
        name: string;
        sourcePod: { containers: { args: string[]; env: { name: string; value?: string }[] }[] };
      }[];
    }[];
    const rewrite = (a: string) =>
      a.replace(/(^|=)\/etc\/wardensec/, "$1/tmp/wardensec").replace(/(^|=)\/var\/run\/secrets/, "$1/tmp/secrets");
    for (const variant of parsed) {
      for (const [name, id] of [
        ["wardensec", "Scanner"],
        ["wardensec-lane", "Lane"],
        ["wardensec-preview", "Preview"],
        ["wardensec-console", "Console"],
        ["wardensec-egress", "Egress"],
      ]) {
        const source = variant.workloads.find((w) => w.name === name)?.sourcePod.containers[0];
        const def = (props(`${id}TaskDefinition`).ContainerDefinitions as CfnObject[])[0] as CfnObject;
        const command = (def.Command as CfnValue[]).map((a) => render(a, { FootprintSize: variant.size }));
        // Every manifest argument, in order; the egress's read of its config mount becomes the grants of the start's root.
        const signedArgs = source?.args.map(rewrite) ?? [];
        if (name === "wardensec-console") expect(signedArgs).toContain("--max-old-space-size=640");
        if (name === "wardensec-preview") {
          expect(signedArgs).toContain("--max-old-space-size=320");
          signedArgs[signedArgs.indexOf("--max-old-space-size=320")] = "--max-old-space-size=768";
        }
        expect(
          name === "wardensec-egress"
            ? signedArgs.flatMap((a) => (a === "--allow-fs-read=/tmp/wardensec-egress" ? [...ECS_BOOT_GRANTS] : [a]))
            : signedArgs,
          `${name} (${variant.size})`,
        ).toEqual(command);
        const env = Object.fromEntries((def.Environment as CfnObject[]).map((e) => [e.Name, e.Value]));
        if (id === "Scanner") expect(env.AWS_REGION).toEqual({ Ref: "AWS::Region" });
        for (const e of source?.env ?? []) {
          if (e.name.startsWith("WARDEN_CASE_NOTICE")) expect(env[e.name], e.name).toBeUndefined();
          else if (ECS_ENV_PARAMETERS[e.name]) expect(env[e.name], e.name).toEqual({ Ref: ECS_ENV_PARAMETERS[e.name] });
          else if (e.name === "HTTPS_PROXY") expect(env[e.name]).toBe(`http://${ECS_PROXY_HOST}:3128`);
          else if (e.name === "NO_PROXY") expect(env[e.name]).toEqual({ "Fn::Sub": ECS_NO_PROXY_SUB });
          else
            expect(render(env[e.name] as CfnValue, { FootprintSize: variant.size }), e.name).toBe(
              rewrite(e.value ?? ""),
            );
        }
        expect(env.WARDEN_RUNTIME).toBe("ecs");
        const added = Object.keys(env).filter((k) => !source?.env.some((e) => e.name === k));
        expect(added.sort(), name).toEqual([
          "WARDEN_ECS_BOOT",
          ...(name === "wardensec" ? ["WARDEN_IMAGE_DIGEST"] : []),
          "WARDEN_INSTALL_ID",
          "WARDEN_RUNTIME",
        ]);
        if (name === "wardensec") expect(env.WARDEN_IMAGE_DIGEST).toEqual({ Ref: "ImageDigest" });
      }
    }
  });

  it("passes through only the closed list of kept environment names", () => {
    expect(Object.keys(ECS_ENV_KEPT).sort()).toEqual([
      "WARDEN_CONFIG",
      "WARDEN_CONSOLE_LISTEN",
      "WARDEN_LANE_MEMORY_LIMIT_MIB",
      "WARDEN_LOG_CONFIG",
    ]);
    // Every name the signed manifest sets is in exactly one list.
    const lists = [ECS_ENV_KEPT, ECS_ENV_PARAMETERS, ECS_ENV_DROPPED, { HTTPS_PROXY: "", NO_PROXY: "" }];
    const signed = (
      JSON.parse(manifest).variants as { workloads: { sourcePod: { containers: { env?: { name: string }[] }[] } }[] }[]
    )
      .flatMap((v) => v.workloads)
      .flatMap((w) => w.sourcePod.containers[0]?.env ?? [])
      .map((e) => e.name);
    for (const name of new Set(signed)) expect(lists.filter((l) => Object.hasOwn(l, name)).length, name).toBe(1);
  });

  it("binds every environment value the chart takes from install values", () => {
    const signedNames = new Set(
      (JSON.parse(manifest).variants[0].workloads as { sourcePod: { containers: { env: { name: string }[] }[] } }[])
        .flatMap((w) => w.sourcePod.containers[0]?.env ?? [])
        .map((e) => e.name),
    );
    // Both forms the chart writes: `{name: X, value: {{ .Values.a }}}` and `- name: X` with `value:` on the next line.
    const fromValues: string[] = [];
    for (const f of ["console.yaml", "lane.yaml", "preview.yaml", "cronjobs.yaml", "egress.yaml"]) {
      const chart = readFileSync(resolve(ROOT, "charts/wardensec/templates", f), "utf8");
      for (const m of chart.matchAll(/name: ([A-Z][A-Z0-9_]*)(?:, |\n[ ]*)value: \{\{-? *\.Values\./g))
        fromValues.push(m[1] as string);
    }
    expect(fromValues.length).toBeGreaterThan(5);
    // The two-line form is read: the case-notice writer takes its value from .Values.image.ref that way.
    expect(fromValues).toContain("WARDEN_CASE_NOTICE_WRITER");
    // No kept name, the one list whose values pass through, takes an install value.
    expect(fromValues.filter((n) => Object.hasOwn(ECS_ENV_KEPT, n))).toEqual([]);
    // A value the default render leaves out (a conditional line) is not in the signed manifest, so it cannot reach a task.
    const unbound = fromValues.filter(
      (n) => signedNames.has(n) && n !== "NO_PROXY" && !ECS_ENV_PARAMETERS[n] && !ECS_ENV_DROPPED[n],
    );
    expect(unbound).toEqual([]);
  });

  it("sizes each task from the manifest's resources", () => {
    expect(ecsTaskSizes(manifest)).toEqual({
      scanner: { cpu: 1024, memory: 3072, tasks: 1 },
      lane: { cpu: 512, memory: 1024, tasks: 1 },
      preview: { cpu: 512, memory: 2048, tasks: 1 },
      console: { cpu: 512, memory: 1024, tasks: 2 },
      egress: { cpu: 256, memory: 512, tasks: 2 },
    });
    expect(fargateSize({ requests: { cpu: "100m" }, limits: { cpu: "200m", memory: "300Mi" } })).toEqual({
      cpu: 256,
      memory: 512,
    });
    expect(() => fargateSize({ requests: {}, limits: { cpu: "64", memory: "1Gi" } })).toThrow(/no Fargate size/);
  });
});

describe("the template", () => {
  it("passes AWS's string constraints", () => {
    const { fields, issues } = constrainedFields(
      { name: "ecs", file: ECS_TEMPLATE_FILE, map: { refs: { Workload: "on" }, getAtts: {}, conditions: {} } },
      template,
    );
    expect(issues).toEqual([]);
    expect(fields.length).toBeGreaterThan(10);
    expect(fields.flatMap(fieldIssues)).toEqual([]);
  });

  it("retains task definition revisions on replacement and stack deletion", () => {
    const definitions = Object.values(resources).filter((r) => r.Type === "AWS::ECS::TaskDefinition");
    expect(definitions).toHaveLength(5);
    for (const r of definitions) expect(r).toMatchObject({ DeletionPolicy: "Retain", UpdateReplacePolicy: "Retain" });
  });

  it("with Workload=off creates no task definition, service or schedule, and with on exactly the five tasks", () => {
    const types = (s: Record<string, CfnObject>) => Object.values(s).map((r) => String(r.Type));
    const workload = [
      "AWS::ECS::TaskDefinition",
      "AWS::ECS::Service",
      "AWS::Scheduler::Schedule",
      "AWS::Scheduler::ScheduleGroup",
    ];
    expect(types(stack({ Workload: "off" })).filter((t) => workload.includes(t))).toEqual([]);
    expect(Object.keys(stack({ Workload: "off" }))).toEqual(
      expect.arrayContaining(["AppSubnetA", "NatGateway", "Cluster", "ExecRole", "ExecScannerRole", "ScannerLogGroup"]),
    );
    const on = types(stack({ Workload: "on" }));
    expect(on.filter((t) => t === "AWS::ECS::TaskDefinition")).toHaveLength(5);
    expect(on.filter((t) => t === "AWS::ECS::Service")).toHaveLength(4);
    expect(on.filter((t) => t === "AWS::Scheduler::Schedule")).toHaveLength(1);
    // A template default that starts tasks would start them on the network act.
    expect((template.Parameters as Record<string, CfnObject>).Workload?.Default).toBe("off");
  });

  it("retains only the task definitions for administrator cleanup", () => {
    for (const [id, r] of Object.entries(resources)) {
      expect(r.DeletionPolicy ?? "Delete", id).toBe(r.Type === "AWS::ECS::TaskDefinition" ? "Retain" : "Delete");
      expect(r.UpdateReplacePolicy ?? "Delete", id).toBe(r.Type === "AWS::ECS::TaskDefinition" ? "Retain" : "Delete");
    }
    for (const [id] of ofType("AWS::Logs::LogGroup")) expect(props(id).RetentionInDays, id).toBe(30);
  });

  it("allows 0.0.0.0/0 out only from the proxy, and routes to the internet only from the proxy's subnet", () => {
    const open: string[] = [];
    for (const [id] of ofType("AWS::EC2::SecurityGroup"))
      for (const rule of (props(id).SecurityGroupEgress ?? []) as CfnObject[])
        if (rule.CidrIp === "0.0.0.0/0" || rule.CidrIpv6 === "::/0" || rule.IpProtocol === "-1")
          open.push(`${id} ${JSON.stringify(rule)}`);
    for (const [id] of ofType("AWS::EC2::SecurityGroupEgress"))
      if (props(id).CidrIp !== undefined || props(id).CidrIpv6 !== undefined) open.push(id);
    expect(open).toEqual([
      'ProxyGroup {"IpProtocol":"tcp","FromPort":443,"ToPort":443,"CidrIp":"0.0.0.0/0","Description":"HTTPS to the hosts the allowlist names"}',
      'EndpointsGroup {"IpProtocol":"-1","CidrIp":"127.0.0.1/32","Description":"nothing"}',
    ]);
    // Every group carries an explicit egress list, so none gets EC2's default rule to anywhere.
    for (const [id] of ofType("AWS::EC2::SecurityGroup")) expect(props(id).SecurityGroupEgress, id).toBeDefined();
    const defaults = ofType("AWS::EC2::Route").map(([id]) => [id, props(id)] as const);
    expect(defaults.map(([id, p]) => [id, p.RouteTableId, p.NatGatewayId ?? p.GatewayId])).toEqual([
      ["PublicDefaultRoute", { Ref: "PublicRoutes" }, { Ref: "InternetGateway" }],
      ["ProxyDefaultRoute", { Ref: "ProxyRoutes" }, { Ref: "NatGateway" }],
    ]);
    const tableOf = (subnet: string) =>
      ofType("AWS::EC2::SubnetRouteTableAssociation").find(
        ([id]) => (props(id).SubnetId as CfnObject).Ref === subnet,
      )?.[1].Properties as CfnObject;
    expect(tableOf("ProxySubnet")?.RouteTableId).toEqual({ Ref: "ProxyRoutes" });
    expect(tableOf("AppSubnetA")?.RouteTableId).toEqual({ Ref: "AppRoutes" });
    expect(tableOf("AppSubnetB")?.RouteTableId).toEqual({ Ref: "AppRoutes" });
    // Only the proxy's tasks sit in the proxy's subnet.
    for (const [id] of [...ofType("AWS::ECS::Service"), ...ofType("AWS::Scheduler::Schedule")]) {
      const p = props(id);
      const net = (
        (p.NetworkConfiguration ??
          ((p.Target as CfnObject).EcsParameters as CfnObject).NetworkConfiguration) as CfnObject
      ).AwsvpcConfiguration as CfnObject;
      expect(JSON.stringify(net.Subnets).includes("ProxySubnet"), id).toBe(id === "EgressService");
    }
  });

  it("lets the console and workers reach only the endpoints, the S3 prefix list and the proxy, which S0 proved enough", () => {
    expect(ECS_TASK_EGRESS).toEqual([
      { to: "S3PrefixListId", port: 443 },
      { to: "EndpointsGroup", port: 443 },
      { to: "ProxyGroup", port: 3128 },
    ]);
    const expected = ECS_TASK_EGRESS.map((r) => `tcp ${r.port}-${r.port} ${r.to}`).sort();
    for (const group of ["ConsoleGroup", "WorkersGroup"]) {
      const rules = [
        ...((props(group).SecurityGroupEgress ?? []) as CfnObject[]),
        ...ofType("AWS::EC2::SecurityGroupEgress")
          .filter(([id]) => (props(id).GroupId as CfnObject).Ref === group)
          .map(([id]) => props(id)),
      ];
      // No rule for DNS or for 169.254.170.2: an extra rule of any kind, or one to an address, fails the match.
      const seen = rules.map((r) => {
        const to = (r.DestinationPrefixListId ?? r.DestinationSecurityGroupId) as CfnObject | undefined;
        return `${r.IpProtocol} ${r.FromPort}-${r.ToPort} ${to?.Ref ?? JSON.stringify(r)}`;
      });
      expect(seen.sort(), group).toEqual(expected);
    }
  });

  it("gives no task a public address", () => {
    for (const [id] of ofType("AWS::EC2::Subnet")) expect(props(id).MapPublicIpOnLaunch, id).toBe(false);
    const services = [...ofType("AWS::ECS::Service"), ...ofType("AWS::Scheduler::Schedule")];
    expect(services).toHaveLength(5);
    for (const [id] of services) {
      const p = props(id);
      const net = (p.NetworkConfiguration ??
        ((p.Target as CfnObject).EcsParameters as CfnObject).NetworkConfiguration) as CfnObject;
      expect((net.AwsvpcConfiguration as CfnObject).AssignPublicIp, id).toBe("DISABLED");
    }
  });

  it("runs each task nonroot on a read-only root, with no capabilities, no privilege and no shell access", () => {
    const defs = ofType("AWS::ECS::TaskDefinition");
    expect(defs).toHaveLength(5);
    for (const [id] of defs) {
      const [c, ...more] = props(id).ContainerDefinitions as CfnObject[];
      expect(more, id).toEqual([]);
      expect(c?.User, id).toBe("65532:65532");
      expect(c?.ReadonlyRootFilesystem, id).toBe(true);
      expect(c?.Privileged, id).toBeUndefined();
      expect(c?.LinuxParameters, id).toEqual({ Capabilities: { Drop: ["ALL"] }, InitProcessEnabled: false });
      expect(c?.MountPoints, id).toEqual([{ SourceVolume: "tmp", ContainerPath: "/tmp", ReadOnly: false }]);
      expect(props(id).Volumes, id).toEqual([{ Name: "tmp" }]);
      const digest = `sha256:${"c".repeat(64)}`;
      expect(render(c?.Image as CfnValue, { ImageDigest: digest }), id).toBe(
        `${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com/wardensec/${INSTALL}/wardensec@${digest}`,
      );
    }
    for (const [id] of ofType("AWS::ECS::Service")) expect(props(id).EnableExecuteCommand, id).toBe(false);
    for (const [id] of ofType("AWS::Scheduler::Schedule")) {
      const target = props(id).Target as CfnObject;
      expect((target.EcsParameters as CfnObject).EnableExecuteCommand, id).toBe(false);
      expect(target.RetryPolicy, id).toEqual({ MaximumRetryAttempts: 0, MaximumEventAgeInSeconds: 900 });
      expect(props(id).ScheduleExpression).toBe("rate(5 minutes)");
    }
  });

  const containerOf = (id: string) =>
    (props(`${id}TaskDefinition`).ContainerDefinitions as CfnObject[])[0] as CfnObject;

  it("checks the health of exactly the egress, lane and preview tasks, with the image's own node and no shell", () => {
    const checks = Object.fromEntries(
      ["Scanner", "Lane", "Preview", "Console", "Egress"].flatMap((id) => {
        const check = containerOf(id).HealthCheck as (CfnObject & { Command: string[] }) | undefined;
        return check === undefined ? [] : [[id, check] as const];
      }),
    );
    expect(Object.keys(checks).sort()).toEqual(["Egress", "Lane", "Preview"]);
    for (const [id, { Command, ...timing }] of Object.entries(checks)) {
      expect(timing, id).toEqual({ Interval: 30, Timeout: 10, Retries: 3, StartPeriod: 60 });
      expect(Command.slice(0, -1), id).toEqual(["CMD", "/nodejs/bin/node", "--max-old-space-size=32", "-e"]);
      expect(Command.at(-1), id).not.toContain("\n");
    }
    // The node path is the one the image is built to run.
    expect(readFileSync(resolve(ROOT, "Dockerfile"), "utf8")).toContain('RUN ["/nodejs/bin/node", ');
    expect(checks.Lane).toEqual(checks.Preview);
  });

  /** The exit code of one check's line, run as ECS runs it: node in a 32 MiB heap. */
  const exitOf = (script: string) =>
    new Promise<number>((done) => {
      execFile(process.execPath, ["--max-old-space-size=32", "-e", script]).once("close", (code) => done(code ?? -1));
    });
  const scriptOf = (id: string) => ((containerOf(id).HealthCheck as CfnObject).Command as string[]).at(-1) as string;

  it("passes a worker whose health file is fresh, and fails one whose file is old or missing", async () => {
    const dir = makeTempDir("wd-health-");
    const file = join(dir, "health");
    expect(scriptOf("Lane").split(ECS_HEALTH_FILE)).toHaveLength(2);
    const script = scriptOf("Lane").replace(ECS_HEALTH_FILE, file);
    expect(await exitOf(script)).toBe(1);
    writeFileSync(file, "");
    expect(await exitOf(script)).toBe(0);
    const old = new Date(Date.now() - ECS_HEALTH_STALE_MS - 1_000);
    utimesSync(file, old, old);
    expect(await exitOf(script)).toBe(1);
    // Six beats fit inside the limit, so one slow write never fails the check.
    expect(ECS_HEALTH_STALE_MS / ECS_HEALTH_BEAT_MS).toBe(6);
  });

  it("passes an egress proxy that accepts a connection, and fails one that does not", async () => {
    const server = createServer((socket) => socket.destroy());
    await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready));
    const { port } = server.address() as AddressInfo;
    expect(scriptOf("Egress").split(`connect(${EGRESS_LISTEN_PORT},`)).toHaveLength(2);
    const script = scriptOf("Egress").replace(`connect(${EGRESS_LISTEN_PORT},`, `connect(${port},`);
    expect(await exitOf(script)).toBe(0);
    await new Promise<void>((closed) => server.close(() => closed()));
    expect(await exitOf(script)).toBe(1);
  });

  it("gives the console 110 seconds to stop, and refuses a manifest that asks for more", () => {
    expect(containerOf("Console").StopTimeout).toBe(110);
    const asking = (seconds: number) => {
      const d = JSON.parse(manifest);
      for (const v of d.variants)
        v.workloads.find(
          (w: { name: string }) => w.name === "wardensec-console",
        ).sourcePod.terminationGracePeriodSeconds = seconds;
      return () => ecsWorkloadResources(JSON.stringify(d));
    };
    expect(asking(110)).not.toThrow();
    expect(asking(111)).toThrow(/wardensec-console asks for 111 seconds to stop/);
  });

  it("runs the console, egress, preview and lane as the plan says, rolled back when a version does not start", () => {
    const count = (id: string, size: string) => render(props(id).DesiredCount as CfnValue, { FootprintSize: size });
    expect([count("ConsoleService", "standard"), count("ConsoleService", "small")]).toEqual([2, 1]);
    expect([count("EgressService", "standard"), count("EgressService", "small")]).toEqual([2, 1]);
    expect([count("LaneService", "standard"), count("LaneService", "small")]).toEqual([1, 1]);
    expect([count("PreviewService", "standard"), count("PreviewService", "small")]).toEqual([1, 1]);
    // The console and egress never lose a serving task to a deploy; the lane and preview never run twice.
    for (const [id, min, max] of [
      ["ConsoleService", 100, 200],
      ["EgressService", 100, 200],
      ["LaneService", 0, 100],
      ["PreviewService", 0, 100],
    ] as const)
      for (const FootprintSize of ["standard", "small"])
        expect(
          render(props(id).DeploymentConfiguration as CfnValue, { FootprintSize }),
          `${id} (${FootprintSize})`,
        ).toMatchObject({ MinimumHealthyPercent: min, MaximumPercent: max });
    for (const [id] of ofType("AWS::ECS::Service"))
      expect((props(id).DeploymentConfiguration as CfnObject).DeploymentCircuitBreaker).toEqual({
        Enable: true,
        Rollback: true,
      });
    expect(props("ConsoleService").LoadBalancers).toEqual([
      { TargetGroupArn: { Ref: "ConsoleTargetGroupArn" }, ContainerName: "container", ContainerPort: 8080 },
    ]);
    expect(props("EgressService").ServiceRegistries).toEqual([
      { RegistryArn: { "Fn::GetAtt": ["ProxyDiscovery", "Arn"] } },
    ]);
    expect(`${props("ProxyDiscovery").Name}.${props("ProxyNamespace").Name}`).toBe(ECS_PROXY_HOST);
    expect(props("ProxyNamespace").Name).toBe(ECS_NAMESPACE);
  });
});

describe("the roles", () => {
  const roles = Object.fromEntries(
    ofType("AWS::IAM::Role").map(([id]) => [String(props(id).RoleName), id] as const),
  ) as Record<string, string>;
  const policyOf = (id: string): Policy =>
    render(((props(id).Policies as CfnObject[])[0] as CfnObject).PolicyDocument as CfnValue) as unknown as Policy;
  const ceilings = parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation/wardensec-boundaries.yaml"), "utf8"))
    .Resources as Record<string, CfnObject>;
  const ecsCeiling = ceilings.EcsBoundary?.Properties as CfnObject;
  const boundary = render(ecsCeiling.PolicyDocument as CfnValue) as unknown as Policy;
  const deploy = parseTemplate(
    readFileSync(resolve(ROOT, "infra/cloudformation/wardensec-base-deploy-ecs.yaml"), "utf8"),
  ).Resources as Record<string, CfnObject>;
  const previewCeiling = deploy.EcsPreviewBoundary?.Properties as CfnObject;
  const previewBoundary = render(previewCeiling.PolicyDocument as CfnValue) as unknown as Policy;
  const none: Policy = { Version: "2012-10-17", Statement: [] };
  const may = (role: string, action: string, resource: string, context: Record<string, string> = {}) => {
    const req = { principal: arnOf(role), action, resource, context };
    const own = evaluate(none, policyOf(roles[role] as string), req, ACCOUNT).verdict;
    const cap = evaluate(none, role === "Wardensec-Ecs-Preview" ? previewBoundary : boundary, req, ACCOUNT).verdict;
    return own === "allow" && cap === "allow";
  };
  const actions = (role: string) =>
    policyOf(roles[role] as string)
      .Statement.flatMap((s) => (typeof s.Action === "string" ? [s.Action] : [...(s.Action ?? [])]))
      .sort();
  const SECRET = `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:wardensec/${INSTALL}/scanner-AbCdEf`;
  const REPO = `arn:aws:ecr:${REGION}:${ACCOUNT}:repository/wardensec/${INSTALL}/wardensec`;
  const LOG = `arn:aws:logs:${REGION}:${ACCOUNT}:log-group:/wardensec/ecs/scanner:log-stream:scanner/container/1`;

  it("use dedicated ECS boundaries with no deploy policy attached", () => {
    expect(Object.keys(roles).sort()).toEqual([
      "Wardensec-Ecs-Egress",
      "Wardensec-Ecs-Exec",
      "Wardensec-Ecs-Exec-Scanner",
      "Wardensec-Ecs-Exec-Worker",
      "Wardensec-Ecs-Preview",
      "Wardensec-Ecs-Schedule",
    ]);
    for (const id of Object.values(roles))
      expect(props(id).PermissionsBoundary).toEqual({
        "Fn::Sub": `arn:\${AWS::Partition}:iam::\${AWS::AccountId}:policy/Wardensec-Boundary-Ecs${id === "PreviewTaskRole" ? "Preview" : ""}`,
      });
    expect(previewCeiling.ManagedPolicyName).toBe("Wardensec-Boundary-EcsPreview");
    expect(Object.keys(previewCeiling).sort()).toEqual(["ManagedPolicyName", "PolicyDocument"]);
    expect(ecsCeiling.ManagedPolicyName).toBe("Wardensec-Boundary-Ecs");
  });

  it("give each boundary its own task role, apart from the execution and schedule roles", () => {
    const taskRoles = Object.fromEntries(
      ofType("AWS::ECS::TaskDefinition").map(([id]) => [id, render(props(id).TaskRoleArn as CfnValue)] as const),
    );
    expect(taskRoles).toEqual({
      ScannerTaskDefinition: arnOf("Wardensec-Hub-ReadOnly"),
      LaneTaskDefinition: arnOf("Wardensec-Hub-ReadOnly"),
      PreviewTaskDefinition: arnOf("Wardensec-Ecs-Preview"),
      ConsoleTaskDefinition: arnOf("Wardensec-Console"),
      EgressTaskDefinition: arnOf("Wardensec-Ecs-Egress"),
    });
    const execRoles = ofType("AWS::ECS::TaskDefinition").map(([id]) => render(props(id).ExecutionRoleArn as CfnValue));
    for (const r of Object.values(taskRoles)) {
      expect(execRoles).not.toContain(r);
      expect(r).not.toBe(arnOf("Wardensec-Ecs-Schedule"));
    }
    for (const [id] of ofType("AWS::ECS::TaskDefinition")) {
      const container = (render(props(id).ContainerDefinitions as CfnValue) as CfnObject[])[0];
      const secrets = Array.isArray(container?.Secrets) ? container.Secrets : [];
      expect(
        secrets.some((secret) => (secret as CfnObject).Name === "WARDEN_EMBERS_SECRET"),
        id,
      ).toBe(id === "ScannerTaskDefinition");
    }
    // The scanner secret reaches only the tasks whose pods mount it.
    expect(
      Object.fromEntries(
        ofType("AWS::ECS::TaskDefinition").map(([id]) => [id, render(props(id).ExecutionRoleArn as CfnValue)]),
      ),
    ).toEqual({
      ScannerTaskDefinition: arnOf("Wardensec-Ecs-Exec-Scanner"),
      LaneTaskDefinition: arnOf("Wardensec-Ecs-Exec-Worker"),
      PreviewTaskDefinition: arnOf("Wardensec-Ecs-Exec-Worker"),
      ConsoleTaskDefinition: arnOf("Wardensec-Ecs-Exec"),
      EgressTaskDefinition: arnOf("Wardensec-Ecs-Exec"),
    });
  });

  const trustOf = (name: string) =>
    render(props(roles[name] as string).AssumeRolePolicyDocument as CfnValue) as unknown as Policy;
  /** Whether ECS, assuming the role with this context, gets its credentials (the principal is checked apart). */
  const assumes = (name: string, sourceArn: string, session: string, account = ACCOUNT) => {
    const doc = trustOf(name);
    const statements = doc.Statement.map((st) => ({ ...st, Principal: undefined, Resource: "*" }));
    const context = { "aws:SourceAccount": account, "aws:SourceArn": sourceArn, "sts:RoleSessionName": session };
    return (
      evaluate(
        none,
        { ...doc, Statement: statements },
        { principal: `arn:aws:iam::${ACCOUNT}:root`, action: "sts:AssumeRole", resource: arnOf(name), context },
        ACCOUNT,
      ).verdict === "allow"
    );
  };
  const TASK_ID = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";

  it("trust a task role only for RunTask's check and for tasks in the cluster wardensec, as S0 proved", () => {
    const statement = (sid: string, arnLike: string, more: Record<string, unknown> = {}) => ({
      Sid: sid,
      Effect: "Allow",
      Principal: { Service: "ecs-tasks.amazonaws.com" },
      Action: "sts:AssumeRole",
      Condition: {
        StringEquals: { "aws:SourceAccount": ACCOUNT },
        ArnLike: { "aws:SourceArn": arnLike },
        ...more,
      },
    });
    const expected = [
      statement("RunTaskRoleCheck", `arn:aws:ecs:${REGION}:${ACCOUNT}:task/*`, {
        StringLike: { "sts:RoleSessionName": "ECSIAMRoleChecker-*" },
      }),
      statement("TaskInWardensecCluster", `arn:aws:ecs:${REGION}:${ACCOUNT}:task/wardensec/*`),
    ];
    expect(trustOf("Wardensec-Ecs-Egress").Statement).toEqual(expected);
    expect(trustOf("Wardensec-Ecs-Preview").Statement).toEqual(expected);
    // The constant the hub's task roles take (U3) renders to the same two statements.
    const subbed = JSON.parse(JSON.stringify(ECS_TASK_TRUST_STATEMENTS), (_k, v) =>
      typeof v === "string" && v.includes("${") ? { "Fn::Sub": v } : v,
    );
    expect(render(subbed)).toEqual(expected);
    expect(iamSize(trustOf("Wardensec-Ecs-Egress"))).toBeLessThanOrEqual(2048);
  });

  it("refuse a task role's credentials to a task in any other cluster", () => {
    const role = "Wardensec-Ecs-Egress";
    const task = (cluster: string) => `arn:aws:ecs:${REGION}:${ACCOUNT}:task/${cluster}/${TASK_ID}`;
    const check = `arn:aws:ecs:${REGION}:${ACCOUNT}:task/${TASK_ID}`;
    // RunTask's check: a source ARN of one segment and the checker's session name.
    expect(assumes(role, check, `ECSIAMRoleChecker-${TASK_ID}`)).toBe(true);
    // The task's own assume, session name = task id: only in the cluster wardensec.
    expect(assumes(role, task("wardensec"), TASK_ID)).toBe(true);
    expect(assumes(role, task("dev"), TASK_ID)).toBe(false);
    expect(assumes(role, task("wardensec-other"), TASK_ID)).toBe(false);
    expect(assumes(role, `arn:aws:ecs:${REGION}:${ACCOUNT}:cluster/dev`, TASK_ID)).toBe(false);
    expect(assumes(role, check, TASK_ID)).toBe(false);
    expect(assumes(role, task("wardensec").replace(REGION, "us-east-1"), TASK_ID)).toBe(false);
    expect(assumes(role, task("wardensec").replace(ACCOUNT, "444455556666"), TASK_ID, "444455556666")).toBe(false);
    expect(
      assumes(
        role,
        `arn:aws:ecs:${REGION}:444455556666:task/${TASK_ID}`,
        `ECSIAMRoleChecker-${TASK_ID}`,
        "444455556666",
      ),
    ).toBe(false);
  });

  it("trust the execution roles from this account and Region only, and the schedule only from Warden's schedule group", () => {
    for (const name of ["Wardensec-Ecs-Exec", "Wardensec-Ecs-Exec-Scanner", "Wardensec-Ecs-Exec-Worker"]) {
      expect(trustOf(name).Statement, name).toEqual([
        {
          Effect: "Allow",
          Principal: { Service: "ecs-tasks.amazonaws.com" },
          Action: "sts:AssumeRole",
          Condition: {
            StringEquals: { "aws:SourceAccount": ACCOUNT },
            ArnLike: { "aws:SourceArn": `arn:aws:ecs:${REGION}:${ACCOUNT}:*` },
          },
        },
      ]);
      // A task of this account in another Region is not given it: there the hub's watcher does not run.
      const task = (region: string) => `arn:aws:ecs:${region}:${ACCOUNT}:task/x/${TASK_ID}`;
      expect(assumes(name, task(REGION), TASK_ID), name).toBe(true);
      expect(assumes(name, task("us-west-2"), TASK_ID), name).toBe(false);
      expect(assumes(name, task(REGION).replace(`:${ACCOUNT}:`, ":444455556666:"), TASK_ID), name).toBe(false);
    }
    expect(trustOf("Wardensec-Ecs-Schedule").Statement).toEqual([
      {
        Effect: "Allow",
        Principal: { Service: "scheduler.amazonaws.com" },
        Action: "sts:AssumeRole",
        Condition: {
          StringEquals: { "aws:SourceAccount": ACCOUNT },
          ArnEquals: { "aws:SourceArn": `arn:aws:scheduler:${REGION}:${ACCOUNT}:schedule-group/wardensec-ecs` },
        },
      },
    ]);
    // The schedule sits in that group, which exists exactly when the schedule does.
    expect(props("ScannerSchedule").GroupName).toEqual({ Ref: "ScheduleGroup" });
    expect(props("ScheduleGroup").Name).toBe("wardensec-ecs");
    expect(resources.ScheduleGroup?.Condition).toBe(resources.ScannerSchedule?.Condition);
    const target = props("ScannerSchedule").Target as CfnObject;
    expect((target.EcsParameters as CfnObject).PropagateTags).toBe("TASK_DEFINITION");
  });

  it("names the schedule group and its schedule inside the deploy policy's own scheduler scope", () => {
    // The deploy role may make, change and delete only schedule-group/wardensec-* and schedule/wardensec-*; a group
    // named outside that scope could never be made by the install service without widening the deploy policy.
    const deploy = readFileSync(resolve(ROOT, "infra/cloudformation/wardensec-base-deploy-ecs.yaml"), "utf8");
    const scopes = [...deploy.matchAll(/Sid: OwnScheduler\d+, Effect: Allow, Resource: !Sub "([^"]+)"/g)].map((m) =>
      String(m[1]).replace(`\${AWS::Partition}`, "aws").replace(`\${AWS::AccountId}`, ACCOUNT),
    );
    expect(scopes).toHaveLength(2);
    const glob = (p: string) => new RegExp(`^${p.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`);
    const inScope = (arn: string) => scopes.some((p) => glob(p).test(arn));
    const group = String(props("ScheduleGroup").Name);
    const name = String(props("ScannerSchedule").Name);
    expect(inScope(`arn:aws:scheduler:${REGION}:${ACCOUNT}:schedule-group/${group}`)).toBe(true);
    expect(inScope(`arn:aws:scheduler:${REGION}:${ACCOUNT}:schedule/${group}/${name}`)).toBe(true);
  });

  it("let the execution roles pull, write task logs and inject only their assigned secrets", () => {
    const pull = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:BatchGetImage",
      "ecr:GetAuthorizationToken",
      "ecr:GetDownloadUrlForLayer",
    ];
    const logs = ["logs:CreateLogStream", "logs:PutLogEvents"];
    expect(actions("Wardensec-Ecs-Exec")).toEqual([...pull, ...logs].sort());
    expect(actions("Wardensec-Ecs-Exec-Scanner")).toEqual(
      [...pull, ...logs, "kms:Decrypt", "secretsmanager:GetSecretValue"].sort(),
    );
    for (const role of ["Wardensec-Ecs-Exec", "Wardensec-Ecs-Exec-Scanner", "Wardensec-Ecs-Exec-Worker"]) {
      expect(may(role, "ecr:BatchGetImage", REPO), role).toBe(true);
      expect(may(role, "ecr:BatchGetImage", `arn:aws:ecr:${REGION}:${ACCOUNT}:repository/someone-else`), role).toBe(
        false,
      );
      expect(may(role, "logs:PutLogEvents", LOG), role).toBe(true);
      expect(
        may(
          role,
          "logs:PutLogEvents",
          `arn:aws:logs:${REGION}:${ACCOUNT}:log-group:/wardensec/ledger/${INSTALL}:log-stream:x`,
        ),
        role,
      ).toBe(false);
      expect(
        may(role, "s3:GetObject", `arn:aws:s3:::wardensec-release-${ACCOUNT}-${INSTALL}/gate/runtime/x`),
        role,
      ).toBe(false);
    }
    expect(may("Wardensec-Ecs-Exec", "secretsmanager:GetSecretValue", SECRET)).toBe(false);
    expect(may("Wardensec-Ecs-Exec-Scanner", "secretsmanager:GetSecretValue", SECRET)).toBe(true);
    expect(
      may(
        "Wardensec-Ecs-Exec-Scanner",
        "secretsmanager:GetSecretValue",
        `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:wardensec/${INSTALL}/people-key-AbCdEf`,
      ),
    ).toBe(false);
    const embers = SECRET.replace("/scanner-", "/embers-");
    expect(may("Wardensec-Ecs-Exec-Scanner", "secretsmanager:GetSecretValue", embers)).toBe(true);
    expect(may("Wardensec-Ecs-Exec", "secretsmanager:GetSecretValue", embers)).toBe(false);
    expect(may("Wardensec-Ecs-Exec-Worker", "secretsmanager:GetSecretValue", embers)).toBe(false);
    expect(may("Wardensec-Ecs-Exec-Scanner", "secretsmanager:GetSecretValue", embers.replace(INSTALL, "another"))).toBe(
      false,
    );
    const key = `arn:aws:kms:${REGION}:${ACCOUNT}:key/1234abcd-12ab-34cd-56ef-1234567890ab`;
    const via = { "kms:ViaService": `secretsmanager.${REGION}.amazonaws.com` };
    const decoyContext = { ...via, "kms:EncryptionContext:SecretARN": embers };
    expect(may("Wardensec-Ecs-Exec-Scanner", "kms:Decrypt", key, decoyContext)).toBe(true);
    expect(may("Wardensec-Ecs-Exec-Worker", "kms:Decrypt", key, decoyContext)).toBe(false);
    expect(
      may("Wardensec-Ecs-Exec-Scanner", "kms:Decrypt", key, { ...via, "kms:EncryptionContext:SecretARN": SECRET }),
    ).toBe(true);
    expect(
      may("Wardensec-Ecs-Exec-Scanner", "kms:Decrypt", key, {
        ...via,
        "kms:EncryptionContext:SecretARN": SECRET.replace("scanner", "people-key"),
      }),
    ).toBe(false);
    expect(may("Wardensec-Ecs-Exec-Scanner", "kms:Decrypt", key, { "kms:EncryptionContext:SecretARN": SECRET })).toBe(
      false,
    );
  });

  it("confines staged secret read and decrypt to scanner execution in this installation", () => {
    const push = SECRET.replace("/scanner-", "/push-staged-");
    const key = `arn:aws:kms:${REGION}:${ACCOUNT}:key/1234`;
    const via = {
      "kms:ViaService": `secretsmanager.${REGION}.amazonaws.com`,
      "kms:EncryptionContext:SecretARN": push,
    };
    for (const role of Object.keys(roles)) {
      const scanner = role === "Wardensec-Ecs-Exec-Scanner";
      expect(may(role, "secretsmanager:GetSecretValue", push), role).toBe(scanner);
      expect(may(role, "kms:Decrypt", key, via), role).toBe(scanner);
      expect(may(role, "kms:Decrypt", key, { "kms:EncryptionContext:SecretARN": push }), role).toBe(false);
      expect(may(role, "secretsmanager:GetSecretValue", push.replace(INSTALL, "other")), role).toBe(false);
      expect(may(role, "secretsmanager:GetSecretValue", `${push}x`), role).toBe(false);
      expect(may(role, "secretsmanager:PutSecretValue", push), role).toBe(false);
      expect(
        may(role, "s3:ListBucket", `arn:aws:s3:::wardensec-release-${ACCOUNT}-${INSTALL}`, {
          "s3:prefix": "gate/runtime/webhooks/",
        }),
      ).toBe(role === "Wardensec-Ecs-Egress");
    }
    expect(may("Wardensec-Ecs-Exec-Worker", "secretsmanager:GetSecretValue", SECRET)).toBe(true);
  });

  it("permits preview inputs and conditional result creation only", () => {
    const role = "Wardensec-Ecs-Preview";
    const bucket = `arn:aws:s3:::wardensec-state-${ACCOUNT}-${INSTALL}`;
    const root = `wardensec/${INSTALL}/`;
    const key = `${bucket}/${root}`;
    const once = { "s3:if-none-match": "*" };
    const result = `${key}previews/${"a".repeat(64)}.json`;
    for (const path of [
      "runs/full.manifest.json",
      "snapshots/x",
      "events/a",
      "lane/receipts/a",
      "ledger/head.json",
      "console/runs/preview-a.json",
      "previews/a.json",
    ]) {
      expect(may(role, "s3:GetObject", key + path), path).toBe(true);
      expect(may(role, "s3:PutObject", key + path, once), path).toBe(path.startsWith("previews/"));
    }
    for (const path of ["runs/", "console/runs/preview-", "events/2026/", "lane/receipts/2026/"])
      expect(may(role, "s3:ListBucket", bucket, { "s3:prefix": root + path }), path).toBe(true);
    for (const path of ["", "console/runs/", "snapshots/", "ledger/", "events-other/"])
      expect(may(role, "s3:ListBucket", bucket, { "s3:prefix": root + path }), path).toBe(false);
    for (const path of ["console/runs/x.json", "console/intent-key.json", "defend/head.json", "ledger/other.json"])
      expect(may(role, "s3:GetObject", key + path)).toBe(false);
    for (const path of ["runs/full.inventory.json", "runs/full.started.json", "runs/full.manifest.json.bak"])
      expect(may(role, "s3:GetObject", key + path), path).toBe(false);
    expect(may(role, "s3:GetObject", `${bucket}/wardensec/other/runs/full.manifest.json`)).toBe(false);
    expect(may(role, "s3:PutObject", result)).toBe(false);
    expect(may(role, "s3:PutObject", result.replace(INSTALL, "other"), once)).toBe(false);
    expect(may(role, "s3:DeleteObject", result)).toBe(false);
    expect(may(role, "sts:AssumeRole", arnOf("Wardensec-Hub-ReadOnly"))).toBe(false);
    const pin = `${bucket.replace("-state-", "-release-")}/gate/runtime/${"c".repeat(64)}`;
    expect(may(role, "s3:GetObjectVersion", pin)).toBe(true);
    expect(may(role, "s3:GetObject", pin)).toBe(false);
    const req = {
      principal: arnOf(role),
      action: "s3:PutObject",
      resource: `${key}console/runs/new.json`,
      context: once,
    };
    expect(evaluate(none, previewBoundary, req, ACCOUNT).verdict).not.toBe("allow");
  });

  it("let the egress proxy read one config prefix and nothing else", () => {
    expect(actions("Wardensec-Ecs-Egress")).toEqual(["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket"]);
    const bucket = `arn:aws:s3:::wardensec-release-${ACCOUNT}-${INSTALL}`;
    expect(may("Wardensec-Ecs-Egress", "s3:GetObject", `${bucket}/gate/runtime/${"a".repeat(64)}`)).toBe(true);
    expect(may("Wardensec-Ecs-Egress", "s3:GetObject", `${bucket}/release.txt`)).toBe(false);
    expect(may("Wardensec-Ecs-Egress", "s3:PutObject", `${bucket}/gate/runtime/x`)).toBe(false);
  });

  it("let the schedule start only the scanner's family in this cluster and pass only its two roles", () => {
    expect(actions("Wardensec-Ecs-Schedule")).toEqual(["ecs:RunTask", "ecs:TagResource", "iam:PassRole"]);
    const scanner = `arn:aws:ecs:${REGION}:${ACCOUNT}:task-definition/wardensec-scanner:7`;
    const cluster = { "ecs:cluster": CLUSTER };
    expect(may("Wardensec-Ecs-Schedule", "ecs:RunTask", scanner, cluster)).toBe(true);
    expect(may("Wardensec-Ecs-Schedule", "ecs:RunTask", scanner, { "ecs:cluster": `${CLUSTER}-other` })).toBe(false);
    expect(may("Wardensec-Ecs-Schedule", "ecs:RunTask", scanner.replace("scanner", "console"), cluster)).toBe(false);
    // Tagging only the tasks RunTask makes in this cluster, as the scheduled run propagates the definition's tags.
    const run = { "ecs:CreateAction": "RunTask" };
    const ownTask = `arn:aws:ecs:${REGION}:${ACCOUNT}:task/wardensec/${TASK_ID}`;
    expect(may("Wardensec-Ecs-Schedule", "ecs:TagResource", ownTask, run)).toBe(true);
    expect(may("Wardensec-Ecs-Schedule", "ecs:TagResource", ownTask, {})).toBe(false);
    expect(may("Wardensec-Ecs-Schedule", "ecs:TagResource", ownTask.replace("/wardensec/", "/dev/"), run)).toBe(false);
    const passed = { "iam:PassedToService": "ecs-tasks.amazonaws.com" };
    expect(may("Wardensec-Ecs-Schedule", "iam:PassRole", arnOf("Wardensec-Hub-ReadOnly"), passed)).toBe(true);
    expect(may("Wardensec-Ecs-Schedule", "iam:PassRole", arnOf("Wardensec-Ecs-Exec-Scanner"), passed)).toBe(true);
    expect(may("Wardensec-Ecs-Schedule", "iam:PassRole", arnOf("Wardensec-Console"), passed)).toBe(false);
    expect(
      may("Wardensec-Ecs-Schedule", "iam:PassRole", arnOf("Wardensec-Hub-ReadOnly"), {
        "iam:PassedToService": "lambda.amazonaws.com",
      }),
    ).toBe(false);
  });

  it("fit IAM's size limits", () => {
    for (const [name, id] of Object.entries(roles)) {
      expect(iamSize(render(props(id).AssumeRolePolicyDocument as CfnValue)), name).toBeLessThanOrEqual(2048);
      expect(iamSize(policyOf(id)), name).toBeLessThanOrEqual(10240);
    }
    expect(iamSize(boundary)).toBeLessThanOrEqual(6144);
    expect(iamSize(previewBoundary)).toBeLessThanOrEqual(6144);
  });
});

describe("the endpoints", () => {
  it("are the S0 set, with private DNS in one zone, behind the endpoints group", () => {
    // S0: the S3 gateway plus these four; Fargate needs no STS endpoint.
    expect([...ECS_INTERFACE_ENDPOINTS]).toEqual(["ecr.api", "ecr.dkr", "logs", "secretsmanager"]);
    const gateways = ofType("AWS::EC2::VPCEndpoint").filter(([id]) => props(id).VpcEndpointType === "Gateway");
    expect(gateways.map(([id]) => [id, render(props(id).ServiceName as CfnValue)])).toEqual([
      ["S3Endpoint", `com.amazonaws.${REGION}.s3`],
    ]);
    const interfaces = ofType("AWS::EC2::VPCEndpoint").filter(([id]) => props(id).VpcEndpointType === "Interface");
    expect(interfaces.map(([id]) => id)).toEqual([...ECS_ENDPOINT_IDS]);
    expect(interfaces.map(([id]) => render(props(id).ServiceName as CfnValue))).toEqual(
      ECS_INTERFACE_ENDPOINTS.map((s) => `com.amazonaws.${REGION}.${s}`),
    );
    for (const [id] of interfaces) {
      expect(props(id).PrivateDnsEnabled, id).toBe(true);
      expect(props(id).SubnetIds, id).toEqual([{ Ref: "AppSubnetA" }]);
      expect(props(id).SecurityGroupIds, id).toEqual([{ Ref: "EndpointsGroup" }]);
      expect(render(props(id).PolicyDocument as CfnValue, { OrgId: "o-abcdefghij" }), id).toEqual({
        Version: "2012-10-17",
        Statement: [
          {
            Effect: "Allow",
            Principal: "*",
            Action: "*",
            Resource: "*",
            Condition: { StringEquals: { "aws:PrincipalOrgID": "o-abcdefghij" } },
          },
        ],
      });
    }
    expect(
      render(props("EcrApiEndpoint").PolicyDocument as CfnValue, { WitnessAccountId: "222222222222" }),
    ).toMatchObject({
      Statement: [{ Condition: { StringEquals: { "aws:PrincipalAccount": [ACCOUNT, "222222222222"] } } }],
    });
  });

  it("give the S3 gateway the hub's own pinned policy", () => {
    const spoke = "Wardensec-Spoke-ReadOnly";
    const org = render(props("S3Endpoint").PolicyDocument as CfnValue, { OrgId: "o-abcdefghij" });
    expect(org).toEqual(s3EndpointPolicy({ orgId: "o-abcdefghij" }, "aws", REGION, spoke));
    expect(judgeS3EndpointPolicy(JSON.stringify(org), { orgId: "o-abcdefghij" }, "aws", REGION, spoke)).toEqual({
      pinned: true,
    });
    const accounts = render(props("S3Endpoint").PolicyDocument as CfnValue, { WitnessAccountId: "222222222222" });
    expect(accounts).toEqual(s3EndpointPolicy({ accounts: [ACCOUNT, "222222222222"] }, "aws", REGION, spoke));
    expect(props("S3Endpoint").RouteTableIds).toEqual([{ Ref: "AppRoutes" }, { Ref: "ProxyRoutes" }]);
  });
});

describe("the act card", () => {
  const shipped = shippedTemplate(Buffer.from(text)).toString("utf8");
  const plan = planFromTemplate("ecs", ECS_TEMPLATE_FILE, parseTemplate(shipped), shipped);
  it("says what every resource type is, and prices the stack in dollars", () => {
    expect(plan.creates.length).toBeGreaterThan(15);
    expect(plan.retains).toMatchObject([{ type: "AWS::ECS::TaskDefinition", count: 5 }]);
    expect(plan.actions).not.toContain("ecs:DeregisterTaskDefinition");
    expect(plan.cost.some((c) => c.charge === "fixed")).toBe(true);
  });

  it("prices each task at the size the render gives it", () => {
    const sizes = ecsTaskSizes(manifest);
    const line = (name: string) => plan.cost.find((c) => c.line === name);
    for (const [name, short] of [
      ["the console", "console"],
      ["the egress proxy", "egress"],
      ["the event lane", "lane"],
      ["the rule preview worker", "preview"],
      ["the scanner", "scanner"],
    ] as const) {
      const size = sizes[short];
      expect(line(name)?.charge, name).toBe("fixed");
      expect(line(name)?.count, name).toBe(size?.tasks);
      expect(line(name)?.unit, name).toContain(`${(size?.cpu ?? 0) / 1024} vCPU and ${(size?.memory ?? 0) / 1024} GB`);
    }
  });
});
