import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { DescribeAddressesCommand, DescribeInstancesCommand, EC2Client } from "@aws-sdk/client-ec2";
import { DescribeTasksCommand, ECSClient } from "@aws-sdk/client-ecs";
import { DescribeNodegroupCommand, EKSClient } from "@aws-sdk/client-eks";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it, vi } from "vitest";
import { type CfnObject, type CfnValue, normalise, parseTemplate } from "../../tools/cfn.js";
import { renderStack } from "../../tools/stack-render.js";
import { footprintText } from "../cli/footprint-view.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { footprintSections } from "../console/pages/footprint.js";
import { ADDRESS_HANDLE, eksRemovalScan, SCAN_REGIONS } from "../footprint/__fixtures__/uninstall.js";
import { priceOf } from "../footprint/prices.js";
import { CENSUS_DEADLINE, inventoryKey, parseInventory } from "../footprint/record.js";
import { egressHosts } from "../install/gate-docs.js";
import { createObsLogger } from "../log.js";
import { Fake, jsonAnswer, REQUEST_ID, xmlAnswer } from "../testing/__fixtures__/awslite-fake.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  HOME_REGION,
  HUB,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { footprintNodeGroups, footprintOwners } from "./footprint-owners.js";
import {
  FOOTPRINT_MARGIN_MS,
  type FootprintSources,
  footprintAfter,
  footprintSources,
  runFootprint,
} from "./footprint-step.js";
import { runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// the full sweep writes the install inventory. The census and the live reads go through the real CloudFormation and
// tagging clients over a recording transport; the release's declared rows come from the catalogue; the record is built
// and written by the production code. Only the account's session and the bucket are stood in for.

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const ID = "q2r3s4t5";
const hubBody = parseTemplate(readFileSync(join(ROOT, "infra/cloudformation/wardensec-hub.yaml"), "utf8")) as {
  Resources: Record<string, { Type: string }>;
};
const CREDS = { accessKeyId: "AKIAEXAMPLE", secretAccessKey: "secret" };
const PLACE = { account: HUB, region: HOME_REGION };
/** The Auto Scaling groups EKS made for the install's node group and for another group in the same cluster. */
const WARDENSEC_ASG = "eks-wardensec-fcd10a85-a7d7-fdfc-01d9-711a7e883940";
const SYSTEM_ASG = "eks-system-1ed10a85-0000-1111-2222-333344445555";
const STACK_ID = (name: string) =>
  `arn:aws:cloudformation:${HOME_REGION}:${HUB}:stack/${name}/2f1c5a80-0000-4000-8000-000000000001`;
const cfnXml = (op: string, result: string) =>
  `<${op}Response xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/"><${op}Result>${result}</${op}Result><ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata></${op}Response>`;

interface Estate {
  /** Stack names that exist at the hub's place; the hub stack lists the hub template's resources. */
  stacks: string[];
  /** Install-tagged ARNs the tag search finds at the hub's place. */
  tagged: string[];
  /** Resources the hub stack lists beyond the template's. */
  extra?: { logical: string; type: string; physical: string }[];
}

function transportFor(e: Estate) {
  const written = new Map<string, Uint8Array>();
  const fake = new Fake((req) => {
    // The estate lives in the hub's home region: every other region of the account is empty.
    const home = req.host.includes(`.${HOME_REGION}.`);
    if (req.host.startsWith("tagging.")) {
      return jsonAnswer(
        { ResourceTagMappingList: (home ? e.tagged : []).map((a) => ({ ResourceARN: a })) },
        200,
        "application/x-amz-json-1.1",
      );
    }
    const action = new URLSearchParams(req.body.toString("utf8")).get("Action");
    const stack = new URLSearchParams(req.body.toString("utf8")).get("StackName");
    if (action === "ListStacks") {
      return xmlAnswer(
        cfnXml(
          "ListStacks",
          `<StackSummaries>${(home ? e.stacks : [])
            .map(
              (n) =>
                `<member><StackId>${STACK_ID(n)}</StackId><StackName>${n}</StackName><StackStatus>CREATE_COMPLETE</StackStatus></member>`,
            )
            .join("")}</StackSummaries>`,
        ),
      );
    }
    if (stack !== "wardensec-hub") {
      return xmlAnswer(
        `<ErrorResponse xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/"><Error><Type>Sender</Type><Code>ValidationError</Code><Message>x</Message></Error><RequestId>${REQUEST_ID}</RequestId></ErrorResponse>`,
        400,
      );
    }
    const members = [
      ...Object.entries(hubBody.Resources).map(([id, r]) => ({ logical: id, type: r.Type, physical: `wd-${id}` })),
      ...(e.extra ?? []),
    ];
    return xmlAnswer(
      cfnXml(
        "ListStackResources",
        `<StackResourceSummaries>${members
          .map(
            (m) =>
              `<member><LogicalResourceId>${m.logical}</LogicalResourceId><PhysicalResourceId>${m.physical}</PhysicalResourceId><ResourceType>${m.type}</ResourceType><ResourceStatus>CREATE_COMPLETE</ResourceStatus></member>`,
          )
          .join("")}</StackResourceSummaries>`,
      ),
    );
  });
  const sources = footprintSources({
    credentials: (account) => Promise.resolve(account === HUB ? CREDS : null),
    store: {
      putIfAbsent: (key, body) => {
        if (written.has(key)) return Promise.resolve("exists");
        written.set(key, body);
        return Promise.resolve("written");
      },
    },
    options: { transport: fake.transport, now: () => new Date("2026-10-20T09:00:00Z") },
  });
  return { sources, written, fake };
}

const RUN = "01JAB3C4D5E6F7G8H9J0K1M2N3";
const input = (sources: FootprintSources, places = [PLACE]) => ({
  sources,
  install_id: ID,
  run_id: RUN,
  at: "2026-10-20T09:00:00.000Z",
  places,
  billingHub: PLACE,
  managementAccountId: null,
  signal: new AbortController().signal,
});

describe("the census and the live read, through the real clients", () => {
  it("lists the stacks that exist, the hub's resources and the install's tag, in the account's own session", async () => {
    const { sources, fake } = transportFor({ stacks: ["wardensec-hub", "someone-elses"], tagged: [] });
    expect(await sources.stacks(PLACE)).toEqual(["wardensec-hub", "someone-elses"]);
    expect((await sources.resources("wardensec-hub", PLACE))?.length).toBe(Object.keys(hubBody.Resources).length);
    expect(await sources.resources("wardensec-gone", PLACE)).toBeNull();
    expect(await sources.tagSearch(PLACE, ID)).toEqual([]);
    expect(fake.requests.every((r) => r.headers.authorization?.includes("AKIAEXAMPLE"))).toBe(true);
    expect(
      fake.requests.filter((r) => r.host.startsWith("tagging.")).map((r) => JSON.parse(r.body.toString()).TagFilters),
    ).toEqual([[{ Key: "wardensec:install-id", Values: [ID] }], [{ Key: "wardensec:install", Values: [ID] }]]);
    // An account the broker holds no session for is not read at all.
    await expect(sources.stacks({ account: "999999999999", region: HOME_REGION })).rejects.toThrow();
  });
});

describe("the inventory of a fixture estate", () => {
  it("records every census place when the stage has already expired", async () => {
    const { sources, written } = transportFor({ stacks: [], tagged: [] });
    const places = [PLACE, { ...PLACE, region: "us-east-2" }];
    const signal = AbortSignal.abort(Object.assign(new Error("wall"), { name: "DeadlineExceeded" }));
    const result = await runFootprint({ ...input(sources, places), signal });
    expect(result.inventory.unread).toEqual(
      expect.arrayContaining(places.map((place) => expect.objectContaining({ place }))),
    );
    const bytes = written.get(`footprint/${RUN}.json`);
    if (bytes === undefined) throw new Error("inventory was not written");
    expect(parseInventory(JSON.parse(Buffer.from(bytes).toString("utf8")))?.unread).toEqual(result.inventory.unread);
    expect(result.receipts).toHaveLength(2);
    expect(result.receipts.every((r) => r.errors.some((e) => e.code === "StageDeadlineReached"))).toBe(true);
    expect(footprintText(result.inventory).join("\n")).not.toContain("Drift: none");
    expect(footprintSections({ kind: "inventory", inventory: result.inventory })).not.toContain("Nothing has drifted");
  });

  it.each([
    ["throw", "TypeError"],
    ["reject", "UnknownError"],
    ["denial", "AccessDenied"],
    ["throttle", "ThrottlingException"],
    ["timeout", "TimeoutError"],
    ["deadline", "AbortError"],
  ])("records an unread ECS output (%s) without losing the readable hub inventory", async (kind, cause) => {
    const { sources } = transportFor({ stacks: ["wardensec-hub"], tagged: [] });
    const signal = new AbortController();
    let attempts = 0;
    const result = await runFootprint({
      ...input({
        ...sources,
        stacks: () => Promise.resolve(["wardensec-hub", "wardensec-ecs"]),
        resources: (stack, place) =>
          stack === "wardensec-ecs" ? Promise.resolve([]) : sources.resources(stack, place),
        ecsRuntimeFacts: () => {
          attempts++;
          const error = Object.assign(new Error(kind), { name: cause === "UnknownError" ? "Error" : cause });
          if (kind === "throw") throw error;
          if (kind === "deadline") signal.abort(error);
          return Promise.reject(error);
        },
      }),
      signal: signal.signal,
      remaining: () => 10_000,
    });
    expect(attempts).toBe(kind === "throttle" || kind === "timeout" ? 3 : 1);
    expect(result.inventory.ecs_egress_cidr).toBeUndefined();
    expect(result.inventory.unread).toContainEqual({ source: "stack", stack: "wardensec-ecs", place: PLACE });
    expect(footprintText(result.inventory).join("\n")).toContain("wardensec-ecs");
    expect(footprintSections({ kind: "inventory", inventory: result.inventory })).not.toContain("Nothing has drifted");
    expect(result.inventory.rows.some((row) => row.origin === "stack:wardensec-hub")).toBe(true);
    expect(result.receipts).toMatchObject([
      {
        region: HOME_REGION,
        status: "FAILED",
        read_observations: [{ subject: "ecs_egress_cidr", status: "unread", cause }],
      },
    ]);
  });

  it("prices the observed ECS size and leaves the compute price unread when the size is unavailable", async () => {
    const { sources } = transportFor({ stacks: ["wardensec-ecs"], tagged: [] });
    for (const footprint of ["small", "standard", null] as const) {
      const result = await runFootprint(
        input({
          ...sources,
          resources: async () => [
            {
              logical_id: "ConsoleService",
              physical_id: `arn:aws:ecs:${HOME_REGION}:${HUB}:service/wardensec/wardensec-console`,
              type: "AWS::ECS::Service",
              status: "CREATE_COMPLETE",
            },
          ],
          ecsRuntimeFacts: async () => ({ footprint }),
        }),
      );
      const want =
        footprint === null
          ? null
          : priceOf(
              "AWS::ECS::Service",
              {
                fargate: { tasks: footprint === "small" ? 1 : 2, vcpu: 0.5, gib: 1 },
              },
              HOME_REGION,
            )?.usd_month;
      expect(result.inventory.rows.find(({ name }) => name === "ConsoleService")?.usd_month).toBe(want);
      if (footprint === null) expect(result.inventory.totals.usd_month_usage_note).toContain("Incomplete subtotal");
    }
  });

  it("calls a listed resource the catalog does not declare drift, and never one it declares missing for want of a plan", async () => {
    const { sources } = transportFor({
      stacks: ["wardensec-hub"],
      tagged: [],
      extra: [{ logical: "AttackerTopic", type: "AWS::SNS::Topic", physical: "exfil" }],
    });
    const r = await runFootprint(input(sources));
    expect(r.inventory.drift.unexpected.map((x) => x.kind)).toEqual(["AWS::SNS::Topic"]);
    expect(r.inventory.drift.missing).toEqual([]);
  });

  it("says which places it could not read, and calls nothing there missing", async () => {
    const { sources } = transportFor({ stacks: ["wardensec-hub"], tagged: [] });
    const elsewhere = { account: "999999999999", region: HOME_REGION };
    const r = await runFootprint(input(sources, [PLACE, elsewhere]));
    expect(r.inventory.unread.map((u) => [u.source, "account" in u.place ? u.place.account : ""]).sort()).toEqual([
      ["stack", "999999999999"],
      ["tag", "999999999999"],
    ]);
    expect(r.inventory.drift.missing).toEqual([]);
  });

  it("writes a run's inventory once: a second write for the run is refused and leaves the first", async () => {
    const { sources, written } = transportFor({ stacks: ["wardensec-hub"], tagged: [] });
    expect((await runFootprint(input(sources))).written).toBe("written");
    const first = written.get(`footprint/${RUN}.json`);
    expect((await runFootprint(input(sources))).written).toBe("exists");
    expect(written.get(`footprint/${RUN}.json`)).toBe(first);
  });
});

describe("the sweep writes it", () => {
  it("writes the census gaps when collection leaves no time for inventory", async () => {
    const estate = makeOfflineEstate();
    const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    installAwsMocks(estate.clock, estate.scenario);
    const fixture = transportFor({ stacks: ["wardensec-hub"], tagged: [] });
    const built = buildStages(estate.deps(1));
    const result = await runLifecycle({
      ...built,
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom("footprint-no-time"),
      stages: {
        ...built.stages,
        collect_aws: footprintAfter(
          async (ctx, a) => {
            const outcome = await built.stages.collect_aws(ctx, a);
            vi.spyOn(ctx.deadline, "remaining").mockReturnValue(FOOTPRINT_MARGIN_MS);
            return outcome;
          },
          { footprint: () => fixture.sources },
        ),
      },
    });
    const key = inventoryKey(result.run_id);
    const stored = fixture.written.get(key);
    if (stored === undefined) throw new Error(`Missing inventory record at ${key}`);
    const inventory = parseInventory(JSON.parse(Buffer.from(stored).toString("utf8")));
    expect(inventory?.unread).toContainEqual({ source: "stack", stack: CENSUS_DEADLINE, place: PLACE });
    if (inventory === null) throw new Error("Invalid inventory record");
    expect(footprintText(inventory).join("\n")).toContain("stack census reached the stage deadline");
    expect(footprintSections({ kind: "inventory", inventory })).toContain("stack census reached the stage deadline");
    expect(result.artifacts.receipts).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          collector: "selfcheck",
          region: HOME_REGION,
          errors: expect.arrayContaining([
            expect.objectContaining({ api: "cloudformation:ListStacks", code: "StageDeadlineReached" }),
          ]),
        }),
      ]),
    );
  }, 90_000);

  it("runs after collection, writes footprint/<run_id>.json once and files the drift with the run's findings", async () => {
    const estate = makeOfflineEstate();
    const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    installAwsMocks(estate.clock, estate.scenario);
    const fixture = transportFor({
      stacks: ["wardensec-hub"],
      tagged: [`arn:aws:iam::${HUB}:role/Wardensec-Maintenance`],
    });
    const result = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom("footprint"),
      ...buildStages({ ...estate.deps(1), footprint: () => fixture.sources }),
    });
    const key = `footprint/${result.run_id}.json`;
    const stored = fixture.written.get(key);
    expect(stored).toBeDefined();
    const inv = parseInventory(JSON.parse(Buffer.from(stored ?? []).toString("utf8")));
    expect(inv?.drift.unexpected.map((x) => x.kind)).toEqual(["AWS::IAM::Role"]);
    const drift = result.artifacts.findings.filter((f) => f.facts.code === "FOOTPRINT_UNEXPECTED");
    expect(drift.map((f) => [f.severity.assigned, f.account])).toEqual([["high", HUB]]);
  }, 90_000);

  it("writes nothing when the run has no sources, and nothing for a profile that is not the full sweep", async () => {
    const estate = makeOfflineEstate();
    const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    installAwsMocks(estate.clock, estate.scenario);
    const result = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom("footprint-none"),
      ...buildStages(estate.deps(1)),
    });
    expect(result.artifacts.findings.some((f) => f.facts.code === "FOOTPRINT_UNEXPECTED")).toBe(false);
  }, 90_000);
});

it.each([false, true])(
  "reads the eleven stacks through the installed proxy with regional tagging denial %s",
  async (denied) => {
    const expected = eksRemovalScan(PLACE);
    const hosts = new Set(
      egressHosts({
        region: HOME_REGION,
        proxiedRegions: SCAN_REGIONS,
        endpointServices: [],
        workloadHosts: [],
        console: false,
        s3ControlAccounts: [],
      }),
    );
    const stacks = [...new Set(expected.rows.map((row) => row.origin.slice("stack:".length)))];
    const transport = new Fake((req) => {
      if (!hosts.has(req.host)) throw new Error("proxy denied");
      if (req.host.startsWith("tagging.")) {
        if (denied && req.host === "tagging.eu-west-1.amazonaws.com") throw new Error("tagging denied");
        return jsonAnswer({ ResourceTagMappingList: [] }, 200, "application/x-amz-json-1.1");
      }
      const form = new URLSearchParams(req.body.toString());
      if (form.get("Action") === "ListStacks") {
        const local = req.host === `cloudformation.${HOME_REGION}.amazonaws.com` ? stacks : [];
        return xmlAnswer(
          cfnXml(
            "ListStacks",
            `<StackSummaries>${local.map((n) => `<member><StackId>${STACK_ID(n)}</StackId><StackName>${n}</StackName><StackStatus>CREATE_COMPLETE</StackStatus></member>`).join("")}</StackSummaries>`,
          ),
        );
      }
      const rows = expected.rows.filter((row) => row.origin === `stack:${form.get("StackName")}`);
      return xmlAnswer(
        cfnXml(
          "ListStackResources",
          `<StackResourceSummaries>${rows.map((r) => `<member><LogicalResourceId>${r.name}</LogicalResourceId><PhysicalResourceId>${r.name === "NothingToCreate" ? ADDRESS_HANDLE : r.id}</PhysicalResourceId><ResourceType>${r.kind}</ResourceType><ResourceStatus>CREATE_COMPLETE</ResourceStatus></member>`).join("")}</StackResourceSummaries>`,
        ),
      );
    });
    let stored = "";
    const sources = footprintSources({
      credentials: async () => CREDS,
      options: { transport: transport.transport },
      store: {
        putIfAbsent: (_key, body) => {
          stored = Buffer.from(body).toString();
          return Promise.resolve("written");
        },
      },
    });
    const scan = await runFootprint(
      input(
        sources,
        SCAN_REGIONS.map((region) => ({ ...PLACE, region })),
      ),
    );
    expect(stored).not.toMatch(/address-fixture\.invalid|X-Amz-/i);
    expect(scan.inventory.totals.stacks).toBe(11);
    expect(scan.inventory.unread).toEqual(denied ? [{ source: "tag", place: { ...PLACE, region: "eu-west-1" } }] : []);
    expect(scan.inventory.rows.find((row) => row.name === "NothingToCreate")?.id).toBe(
      expected.rows.find((row) => row.name === "NothingToCreate")?.id,
    );
  },
);

it("matches declared ECS resources and their children in the inventory that feeds the card", async () => {
  const base = `arn:aws:ecs:${PLACE.region}:${PLACE.account}:`;
  const task = `${base}task/wardensec/${"a".repeat(32)}`;
  const definition = `${base}task-definition/wardensec-scanner:3`;
  const eni = `arn:aws:ec2:${PLACE.region}:${PLACE.account}:network-interface/eni-0123456789abcdef0`;
  const eip = eni.replace("network-interface/eni-", "elastic-ip/eipalloc-");
  const rule = `arn:aws:events:${PLACE.region}:${PLACE.account}:rule/bus/rule`;
  const queue = `arn:aws:sqs:${PLACE.region}:${PLACE.account}:lane`;
  const stranger = task.replaceAll("aaaa", "bbbb");
  const clients = { ecs: new ECSClient({ region: PLACE.region }), ec2: new EC2Client({ region: PLACE.region }) };
  mockClient(clients.ec2)
    .on(DescribeAddressesCommand)
    .resolves({
      Addresses: [
        {
          AllocationId: "eipalloc-0123456789abcdef0",
          PublicIp: "203.0.113.10",
        },
      ],
    });
  mockClient(clients.ecs)
    .on(DescribeTasksCommand, { cluster: "wardensec", tasks: [task, stranger] })
    .resolves({
      tasks: [
        {
          taskArn: task,
          taskDefinitionArn: definition,
          attachments: [
            {
              type: "ElasticNetworkInterface",
              details: [{ name: "networkInterfaceId", value: "eni-0123456789abcdef0" }],
            },
          ],
        },
        { taskArn: stranger, taskDefinitionArn: `${definition}0` },
      ],
    });
  const resource = (logical_id: string, type: string, physical_id: string) => ({
    logical_id,
    type,
    physical_id,
    status: "CREATE_COMPLETE",
  });
  const { sources } = transportFor({ stacks: [], tagged: [] });
  const result = await runFootprint(
    input({
      ...sources,
      stacks: async () => ["wardensec-ecs", "wardensec-hub"],
      resources: async (stack) =>
        stack === "wardensec-ecs"
          ? [
              resource("Cluster", "AWS::ECS::Cluster", "wardensec"),
              resource("ScannerTaskDefinition", "AWS::ECS::TaskDefinition", definition),
              resource("NatAddress", "AWS::EC2::EIP", "203.0.113.10"),
            ]
          : [
              resource("LaneInRule", "AWS::Events::Rule", "bus|rule"),
              resource(
                "LaneQueue",
                "AWS::SQS::Queue",
                `https://sqs.${PLACE.region}.amazonaws.com/${PLACE.account}/lane`,
              ),
            ],
      tagSearch: async () =>
        footprintOwners(PLACE, [task, eni, eip, rule, queue, rule.replace("bus/rule", "other/rule"), stranger], {
          ecs: () => clients.ecs,
          ec2: () => clients.ec2,
          eks: () => new EKSClient({ region: PLACE.region }),
        }),
    }),
  );
  expect(result.inventory.drift.unexpected.map((row) => row.kind).sort()).toEqual(["aws:ecs/task", "aws:events/rule"]);
});

it("matches the administrator network and principal-first gate entries only in their declared scope", async () => {
  const stack = `wardensec-eks-network-${ID}`;
  const groups = ["HandsGroup", "NodeGroup", "ConsoleGroup", "AlbGroup", "ChecksGroup", "VerifierGroup"];
  const sg = (n: number) => `sg-${String(n).padStart(17, "0")}`;
  const arn = (n: number) => `arn:aws:ec2:${PLACE.region}:${HUB}:security-group/${sg(n)}`;
  const roles = {
    HandsAccessEntry: "Wardensec-Gate-Kube",
    RetireKubeAccessEntry: "Wardensec-Gate-Retire-Kube",
    InstallerAccessEntry: "Wardensec-Installer",
  };
  const entry = (role: string, cluster = "demo") =>
    `arn:aws:eks:${PLACE.region}:${HUB}:access-entry/${cluster}/role/${HUB}/${role}/00000000-0000-4000-8000-000000000001`;
  const foreign = [arn(7), arn(8), arn(9), entry("other"), entry(roles.InstallerAccessEntry, "other")];
  const tagged = [...groups.map((_, n) => arn(n)), ...Object.values(roles).map((r) => entry(r)), ...foreign];
  const { sources } = transportFor({ stacks: [], tagged });
  const result = await runFootprint(
    input({
      ...sources,
      stacks: () => Promise.resolve([stack, "wardensec-gate", "wardensec-eks-network-aaaaaaaa"]),
      resources: (name) =>
        Promise.resolve(
          name === "wardensec-gate"
            ? Object.entries(roles).map(([logical_id, role]) => ({
                logical_id,
                type: "AWS::EKS::AccessEntry",
                physical_id: `arn:aws:iam::${HUB}:role/${role}|demo`,
                status: "CREATE_COMPLETE",
              }))
            : [...groups, "ExtraGroup", "OtherGroup", "HandsGroup", "AlbGroup"].map((logical_id, n) => ({
                logical_id,
                type: n === 8 ? "AWS::EC2::SecurityGroupIngress" : "AWS::EC2::SecurityGroup",
                physical_id: sg(n),
                status: n === 9 ? "DELETE_COMPLETE" : "CREATE_COMPLETE",
              })),
        ),
    }),
  );
  expect(result.inventory.drift.unexpected.map((r) => r.id).sort()).toEqual(foreign.sort());
});

it("recognizes the ECS preview policy on the shared deployment stack and confirms stale subnet tags with EC2", async () => {
  const subnet = (n: number) => `subnet-${String(n).padStart(17, "0")}`;
  const arn = (n: number) => `arn:aws:ec2:${PLACE.region}:${HUB}:subnet/${subnet(n)}`;
  const { sources } = transportFor({ stacks: [], tagged: [arn(1), arn(2), arn(3)] });
  const asked: string[] = [];
  const result = await runFootprint(
    input({
      ...sources,
      stacks: () => Promise.resolve(["wardensec-ecs", "wardensec-base-deploy"]),
      resources: (stack) =>
        Promise.resolve(
          stack === "wardensec-ecs"
            ? [
                {
                  logical_id: "AppSubnetA",
                  type: "AWS::EC2::Subnet",
                  physical_id: subnet(1),
                  status: "CREATE_COMPLETE",
                },
              ]
            : ["EcsPreviewBoundary", "UnexpectedBoundary"].map((logical_id) => ({
                logical_id,
                type: "AWS::IAM::ManagedPolicy",
                status: "CREATE_COMPLETE",
                physical_id: `arn:aws:iam::${HUB}:policy/Wardensec-Boundary-EcsPreview`,
              })),
        ),
      ecsRuntimeFacts: () => Promise.resolve({ footprint: "small", egressCidr: "203.0.113.10/32" }),
      subnetPresent: (_place, id) => {
        asked.push(id);
        return Promise.resolve(id !== subnet(2));
      },
    }),
  );
  expect(result.inventory.rows.find((r) => r.name === "EcsPreviewBoundary")?.why).toBe(
    "base-deploy-ecs/EcsPreviewBoundary",
  );
  expect(asked.sort()).toEqual([subnet(2), subnet(3)]);
  expect(result.inventory.drift.unexpected.map((r) => r.name).sort()).toEqual(["UnexpectedBoundary", subnet(3)]);
});

it.each(["present", "InvalidSubnetID.NotFound", "UnauthorizedOperation", "empty", "wrong id", "truncated"])(
  "confirms an unmatched subnet by its exact id (%s)",
  async (mode) => {
    const id = "subnet-0123456789abcdef0";
    const fake = new Fake((req) => {
      const params = new URLSearchParams(req.body.toString("utf8"));
      expect(params.get("Action")).toBe("DescribeSubnets");
      expect(params.get("SubnetId.1")).toBe(id);
      if (mode === "InvalidSubnetID.NotFound" || mode === "UnauthorizedOperation")
        return xmlAnswer(
          `<Response><Errors><Error><Code>${mode}</Code><Message>refused</Message></Error></Errors><RequestID>${REQUEST_ID}</RequestID></Response>`,
          400,
        );
      const item = `<item><subnetId>${mode === "wrong id" ? "subnet-11111111111111111" : id}</subnetId><vpcId>vpc-0123456789abcdef0</vpcId></item>`;
      return xmlAnswer(
        `<DescribeSubnetsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>${REQUEST_ID}</requestId><subnetSet>${mode === "empty" ? "" : item}</subnetSet>${mode === "truncated" ? "<nextToken>more</nextToken>" : ""}</DescribeSubnetsResponse>`,
      );
    });
    const sources = footprintSources({
      credentials: () => Promise.resolve(CREDS),
      store: { putIfAbsent: () => Promise.resolve("written") },
      options: { transport: fake.transport, now: () => new Date("2026-10-20T09:00:00Z") },
    });
    const result = sources.subnetPresent?.(PLACE, id);
    if (mode === "present" || mode === "InvalidSubnetID.NotFound")
      await expect(result).resolves.toBe(mode === "present");
    else await expect(result).rejects.toThrow();
  },
);

it.each([
  [1, 71.84],
  [2, 143.68],
  [3, 215.52],
] as const)(
  "prices the live cluster at its desired size of %i even without tagged instances",
  async (desiredSize, usd) => {
    const client = new EKSClient({ region: PLACE.region });
    const eks = mockClient(client);
    eks
      .on(DescribeNodegroupCommand, { clusterName: "demo-eks", nodegroupName: "wardensec" })
      .resolves({ nodegroup: { scalingConfig: { desiredSize } } });
    const { sources } = transportFor({ stacks: [], tagged: [] });
    const nodeGroup = footprintNodeGroups(() => client);
    const result = await runFootprint(
      input({
        ...sources,
        stacks: async () => ["wardensec-cluster"],
        resources: async () => [
          {
            logical_id: "NodeGroup",
            type: "AWS::EKS::Nodegroup",
            physical_id: "demo-eks/wardensec",
            status: "CREATE_COMPLETE",
          },
        ],
        nodeGroup,
      }),
    );
    expect(result.inventory.rows).toMatchObject([
      { name: "NodeGroup", usd_month: usd, usd_basis: expect.stringContaining(`${desiredSize} m5.large`) },
    ]);
    expect(result.inventory.totals.usd_month_fixed).toBe(usd);
    await nodeGroup(PLACE, "demo-eks/wardensec");
    expect(eks.commandCalls(DescribeNodegroupCommand)).toHaveLength(1);
  },
);

it("leaves an unread live group unpriced instead of charging for the template default", async () => {
  const { sources } = transportFor({ stacks: [], tagged: [] });
  const result = await runFootprint(
    input({
      ...sources,
      stacks: async () => ["wardensec-cluster"],
      resources: async () => [
        {
          logical_id: "NodeGroup",
          type: "AWS::EKS::Nodegroup",
          physical_id: "demo-eks/wardensec",
          status: "CREATE_COMPLETE",
        },
      ],
      nodeGroup: () => Promise.reject(new Error("AccessDenied")),
    }),
  );
  expect(result.inventory.rows[0]?.usd_month).toBeNull();
  expect(result.inventory.totals.usd_month_usage_note).toContain("Incomplete subtotal");
  expect(result.receipts.some((r) => r.status === "FAILED")).toBe(true);
});

it("matches an EKS node group's instance, volumes and interface, and the gate's access entries, to what declares them", async () => {
  const cluster = "demo-eks";
  const ec2 = (resource: string) => `arn:aws:ec2:${PLACE.region}:${PLACE.account}:${resource}`;
  const instance = ec2("instance/i-0eea70a0a0fdbaef7");
  const eni = ec2("network-interface/eni-0874cacde06f79fce");
  const root = ec2("volume/vol-06470460c4dca46d8");
  const data = ec2("volume/vol-0f86fb3537b49c072");
  const stranger = ec2("instance/i-0123456789abcdef0");
  const eks = `arn:aws:eks:${PLACE.region}:${PLACE.account}:`;
  const group = `${eks}nodegroup/${cluster}/wardensec/fcd10a85-a7d7-fdfc-01d9-711a7e883940`;
  const entry = (role: string, uuid: string) => `${eks}access-entry/${cluster}/role/${PLACE.account}/${role}/${uuid}`;
  const hands = entry("Wardensec-Gate-Kube", "cad10a82-e095-641e-1816-07f5e01b50ee");
  const retire = entry("Wardensec-Gate-Retire-Kube", "a8d10a82-e05a-2369-b442-60bf0a7fbdd3");
  const installer = entry("Wardensec-Installer", "acd10a82-96f3-379f-cc83-bbbb04a71ee4");
  const principal = (role: string) => `${cluster}|arn:aws:iam::${PLACE.account}:role/${role}`;
  const clients = {
    ecs: new ECSClient({ region: PLACE.region }),
    ec2: new EC2Client({ region: PLACE.region }),
    eks: new EKSClient({ region: PLACE.region }),
  };
  mockClient(clients.eks)
    .on(DescribeNodegroupCommand, { clusterName: cluster, nodegroupName: "wardensec" })
    .resolves({ nodegroup: { resources: { autoScalingGroups: [{ name: WARDENSEC_ASG }] } } })
    .on(DescribeNodegroupCommand, { clusterName: cluster, nodegroupName: "system" })
    .resolves({ nodegroup: { resources: { autoScalingGroups: [{ name: SYSTEM_ASG }] } } });
  mockClient(clients.ec2)
    .on(DescribeInstancesCommand, { InstanceIds: ["i-0eea70a0a0fdbaef7", "i-0123456789abcdef0"] })
    .resolves({
      Reservations: [
        {
          Instances: [
            {
              InstanceId: "i-0eea70a0a0fdbaef7",
              Tags: [
                { Key: "eks:cluster-name", Value: cluster },
                { Key: "eks:nodegroup-name", Value: "wardensec" },
                { Key: "aws:autoscaling:groupName", Value: WARDENSEC_ASG },
              ],
              BlockDeviceMappings: [
                { DeviceName: "/dev/xvda", Ebs: { VolumeId: "vol-06470460c4dca46d8", DeleteOnTermination: true } },
                { DeviceName: "/dev/xvdb", Ebs: { VolumeId: "vol-0f86fb3537b49c072", DeleteOnTermination: true } },
              ],
              NetworkInterfaces: [
                { NetworkInterfaceId: "eni-0874cacde06f79fce", Attachment: { DeleteOnTermination: true } },
              ],
            },
            // Another node group's instance that carries the tag: not this install's group, so not matched to it.
            {
              InstanceId: "i-0123456789abcdef0",
              Tags: [
                { Key: "eks:cluster-name", Value: cluster },
                { Key: "eks:nodegroup-name", Value: "system" },
                { Key: "aws:autoscaling:groupName", Value: SYSTEM_ASG },
              ],
            },
          ],
        },
      ],
    });
  const resource = (logical_id: string, type: string, physical_id: string) => ({
    logical_id,
    type,
    physical_id,
    status: "CREATE_COMPLETE",
  });
  const { sources } = transportFor({ stacks: [], tagged: [] });
  const result = await runFootprint(
    input({
      ...sources,
      stacks: async () => ["wardensec-cluster", "wardensec-gate"],
      resources: async (stack) =>
        stack === "wardensec-cluster"
          ? [resource("NodeGroup", "AWS::EKS::Nodegroup", `${cluster}/wardensec`)]
          : [
              resource("HandsAccessEntry", "AWS::EKS::AccessEntry", principal("Wardensec-Gate-Kube")),
              resource("RetireKubeAccessEntry", "AWS::EKS::AccessEntry", principal("Wardensec-Gate-Retire-Kube")),
              resource("InstallerAccessEntry", "AWS::EKS::AccessEntry", principal("Wardensec-Installer")),
            ],
      tagSearch: async () =>
        footprintOwners(PLACE, [instance, eni, root, data, group, hands, retire, installer, stranger], {
          ecs: () => clients.ecs,
          ec2: () => clients.ec2,
          eks: () => clients.eks,
        }),
    }),
  );
  // Each is the node group's or the gate stack's; only the other group's instance is not this install's.
  expect(result.inventory.drift.unexpected.map((row) => row.id)).toEqual([stranger]);
  expect(result.inventory.unread).toEqual([]);
});

it("leaves the inventory incomplete when an instance's owner cannot be read, never guessing it", async () => {
  const instance = `arn:aws:ec2:${PLACE.region}:${PLACE.account}:instance/i-0eea70a0a0fdbaef7`;
  const volume = `arn:aws:ec2:${PLACE.region}:${PLACE.account}:volume/vol-06470460c4dca46d8`;
  const clients = {
    ecs: new ECSClient({ region: PLACE.region }),
    ec2: new EC2Client({ region: PLACE.region }),
    eks: new EKSClient({ region: PLACE.region }),
  };
  mockClient(clients.ec2).on(DescribeInstancesCommand).rejects(new Error("AccessDenied"));
  const rows = await footprintOwners(PLACE, [instance, volume], {
    ecs: () => clients.ecs,
    ec2: () => clients.ec2,
    eks: () => clients.eks,
  });
  expect(rows).toEqual([
    { arn: instance, ownershipUnread: true },
    { arn: volume, ownershipUnread: true },
  ]);
});

// A managed node group's instance carries the reserved tag aws:autoscaling:groupName, which only AWS writes; the eks:
// tags are ordinary tags anyone who can tag the instance can set. Ownership needs the reserved tag to name an Auto
// Scaling group EKS itself reports for the group the eks: tags name.
const eksStub = (c: EKSClient) => mockClient(c);
type EksStub = ReturnType<typeof eksStub>;

describe("node-group ownership rests on the tag only AWS writes", () => {
  const cluster = "demo-eks";
  const ec2 = (resource: string) => `arn:aws:ec2:${PLACE.region}:${PLACE.account}:${resource}`;
  const instance = ec2("instance/i-0eea70a0a0fdbaef7");
  const volume = ec2("volume/vol-06470460c4dca46d8");
  const eni = ec2("network-interface/eni-0874cacde06f79fce");
  const eksTags = [
    { Key: "eks:cluster-name", Value: cluster },
    { Key: "eks:nodegroup-name", Value: "wardensec" },
  ];
  const launched = (tags: { Key: string; Value: string }[], deleted = true) => ({
    InstanceId: "i-0eea70a0a0fdbaef7",
    Tags: tags,
    BlockDeviceMappings: [
      { DeviceName: "/dev/xvda", Ebs: { VolumeId: "vol-06470460c4dca46d8", DeleteOnTermination: deleted } },
    ],
    NetworkInterfaces: [{ NetworkInterfaceId: "eni-0874cacde06f79fce", Attachment: { DeleteOnTermination: deleted } }],
  });
  const owners = (tags: { Key: string; Value: string }[], eksAnswer: (m: EksStub) => void, deleted = true) => {
    const clients = {
      ecs: new ECSClient({ region: PLACE.region }),
      ec2: new EC2Client({ region: PLACE.region }),
      eks: new EKSClient({ region: PLACE.region }),
    };
    mockClient(clients.ec2)
      .on(DescribeInstancesCommand)
      .resolves({ Reservations: [{ Instances: [launched(tags, deleted)] }] });
    const eks = eksStub(clients.eks);
    eksAnswer(eks);
    return {
      eks,
      rows: () =>
        footprintOwners(PLACE, [instance, volume, eni], {
          ecs: () => clients.ecs,
          ec2: () => clients.ec2,
          eks: () => clients.eks,
        }),
    };
  };
  const theGroup = (m: EksStub) => {
    m.on(DescribeNodegroupCommand, { clusterName: cluster, nodegroupName: "wardensec" }).resolves({
      nodegroup: { resources: { autoScalingGroups: [{ name: WARDENSEC_ASG }] } },
    });
  };
  const footprintOf = (tagged: Awaited<ReturnType<typeof footprintOwners>>) => {
    const { sources } = transportFor({ stacks: [], tagged: [] });
    return runFootprint(
      input({
        ...sources,
        stacks: async () => ["wardensec-cluster"],
        resources: async () => [
          {
            logical_id: "NodeGroup",
            type: "AWS::EKS::Nodegroup",
            physical_id: `${cluster}/wardensec`,
            status: "CREATE_COMPLETE",
          },
        ],
        tagSearch: async () => tagged,
      }),
    );
  };

  it("owns a real node-group instance, and what it launched with, by the Auto Scaling group EKS reports", async () => {
    const o = owners([...eksTags, { Key: "aws:autoscaling:groupName", Value: WARDENSEC_ASG }], theGroup);
    const rows = await o.rows();
    expect(rows).toEqual([
      { arn: instance, nodeGroupOwner: `${cluster}/wardensec` },
      { arn: volume, nodeGroupOwner: `${cluster}/wardensec` },
      { arn: eni, nodeGroupOwner: `${cluster}/wardensec` },
    ]);
    expect(o.eks.commandCalls(DescribeNodegroupCommand)).toHaveLength(1);
    const result = await footprintOf(rows);
    expect(result.inventory.drift.unexpected).toEqual([]);
    expect(result.inventory.unread).toEqual([]);
  });

  // A volume or interface set to outlive the instance stays when the node group goes: it is never credited to the group.
  it("leaves what the instance launched with but does not delete with it in the row no template declares", async () => {
    const o = owners([...eksTags, { Key: "aws:autoscaling:groupName", Value: WARDENSEC_ASG }], theGroup, false);
    const rows = await o.rows();
    expect(rows).toEqual([{ arn: instance, nodeGroupOwner: `${cluster}/wardensec` }, { arn: volume }, { arn: eni }]);
    const result = await footprintOf(rows);
    expect(result.inventory.drift.unexpected.map((r) => r.id).sort()).toEqual([eni, volume].sort());
    expect(result.inventory.unread).toEqual([]);
  });

  it.each([
    ["only the eks: tags", eksTags],
    ["eks: tags and another Auto Scaling group", [...eksTags, { Key: "aws:autoscaling:groupName", Value: "intruder" }]],
  ])("leaves an instance with %s in the row no template declares", async (_what, tags) => {
    const o = owners(tags, theGroup);
    const rows = await o.rows();
    expect(rows).toEqual([{ arn: instance }, { arn: volume }, { arn: eni }]);
    const result = await footprintOf(rows);
    expect(result.inventory.drift.unexpected.map((r) => r.id).sort()).toEqual([instance, eni, volume].sort());
    expect(result.inventory.unread).toEqual([]);
  });

  it("leaves the instance and what it launched with unread, never clean, when EKS does not answer", async () => {
    const o = owners([...eksTags, { Key: "aws:autoscaling:groupName", Value: WARDENSEC_ASG }], (m) => {
      m.on(DescribeNodegroupCommand).rejects(Object.assign(new Error("denied"), { name: "AccessDeniedException" }));
    });
    const rows = await o.rows();
    expect(rows).toEqual([
      { arn: instance, ownershipUnread: true, unreadNodeGroup: `${cluster}/wardensec` },
      { arn: volume, ownershipUnread: true },
      { arn: eni, ownershipUnread: true },
    ]);
    const result = await footprintOf(rows);
    expect(result.inventory.drift.unexpected).toEqual([]);
    // The gap carries the group, so the uninstall's refusal can name it (uninstall-plan.ts inventoryIncompleteWords).
    expect(result.inventory.unread).toEqual([{ source: "tag", place: PLACE, node_groups: [`${cluster}/wardensec`] }]);
  });

  it("does not own an instance whose node group EKS no longer knows", async () => {
    const o = owners([...eksTags, { Key: "aws:autoscaling:groupName", Value: WARDENSEC_ASG }], (m) => {
      m.on(DescribeNodegroupCommand).rejects(Object.assign(new Error("gone"), { name: "ResourceNotFoundException" }));
    });
    expect(await o.rows()).toEqual([{ arn: instance }, { arn: volume }, { arn: eni }]);
  });
});

describe("Cost Explorer billed cost reconciliation", () => {
  it.each(["true", "false"])("limits the hub billing grant with ManagementAccount=%s", (management) => {
    const template = parseTemplate(readFileSync(join(ROOT, "infra/cloudformation/wardensec-hub.yaml"), "utf8"));
    const parameters = template.Parameters as Record<string, CfnObject>;
    const required = Object.fromEntries(
      Object.entries(parameters)
        .filter(([, p]) => p.Default === undefined)
        .map(([name, p]) => [name, p.Type === "CommaDelimitedList" ? [] : name]),
    );
    const pseudo = {
      "AWS::Region": HOME_REGION,
      "AWS::Partition": "aws",
      "AWS::AccountId": HUB,
      "AWS::URLSuffix": "amazonaws.com",
    };
    const stack = renderStack(template, { ...required, ManagementAccount: management }, pseudo);
    const role = stack.resources.HubRole as { Properties: { Policies: CfnValue[] } };
    const billing = role.Properties.Policies.filter((p) => JSON.stringify(p).includes("ce:GetCostAndUsage"));
    const rendered = normalise(billing, { refs: {}, getAtts: {}, conditions: {}, pseudo });
    expect(rendered).toEqual(
      management === "true"
        ? []
        : [
            {
              PolicyName: "ReadInstallCost",
              PolicyDocument: {
                Version: "2012-10-17",
                Statement: [
                  {
                    Effect: "Allow",
                    Sid: "ReadInstallCost",
                    Action: "ce:GetCostAndUsage",
                    Resource: `arn:aws:billing::${HUB}:billingview/primary`,
                  },
                ],
              },
            },
          ],
    );
  });
  it("sums unblended USD and returns zero on a complete bill with no tagged rows", async () => {
    const { costExplorerClient } = await import("../awslite/svc/ce.js");
    const withRows = new Fake((req) => {
      expect(req.host).toBe("ce.us-east-1.amazonaws.com");
      const body = JSON.parse(req.body.toString("utf8")) as { Filter: unknown; BillingViewArn: string };
      expect(body.BillingViewArn).toBe(`arn:aws:billing::${PLACE.account}:billingview/primary`);
      expect(body.Filter).toEqual({
        And: [
          { Dimensions: { Key: "LINKED_ACCOUNT", Values: [PLACE.account] } },
          { Tags: { Key: "wardensec:install", Values: [ID], MatchOptions: ["EQUALS"] } },
        ],
      });
      return jsonAnswer(
        {
          ResultsByTime: [
            {
              Groups: [
                { Keys: ["Amazon S3", "TimedStorage"], Metrics: { UnblendedCost: { Amount: "12.50", Unit: "USD" } } },
                { Keys: ["AWS Lambda", "Request"], Metrics: { UnblendedCost: { Amount: "-3.25", Unit: "USD" } } },
              ],
            },
          ],
        },
        200,
        "application/x-amz-json-1.1",
      );
    });
    const ce = costExplorerClient({
      region: HOME_REGION,
      credentials: () => CREDS,
      transport: withRows.transport,
      now: () => new Date("2026-10-20T09:00:00Z"),
    });
    expect(await ce.billedForInstall(PLACE.account, ID, "2026-09-20", "2026-10-20")).toBe(9.25);

    const empty = new Fake(() => jsonAnswer({ ResultsByTime: [{ Groups: [] }] }, 200, "application/x-amz-json-1.1"));
    const ceEmpty = costExplorerClient({
      region: HOME_REGION,
      credentials: () => CREDS,
      transport: empty.transport,
      now: () => new Date("2026-10-20T09:00:00Z"),
    });
    expect(await ceEmpty.billedForInstall(PLACE.account, ID, "2026-09-20", "2026-10-20")).toBe(0);
  });

  it("rejects a partial bill at the page limit", async () => {
    const { costExplorerClient } = await import("../awslite/svc/ce.js");
    const continuing = new Fake(() =>
      jsonAnswer({ ResultsByTime: [], NextPageToken: "more" }, 200, "application/x-amz-json-1.1"),
    );
    const limited = costExplorerClient({
      region: HOME_REGION,
      credentials: () => CREDS,
      transport: continuing.transport,
    });
    await expect(limited.billedForInstall(PLACE.account, ID, "2026-09-20", "2026-10-20")).rejects.toThrow(
      "could not be read in full",
    );
  });

  it("reports a billing read failure and stores zero billed spend for net credits", async () => {
    const { sources } = transportFor({ stacks: ["wardensec-hub"], tagged: [] });
    let calls = 0;
    const skipped = await runFootprint({
      ...input({ ...sources, billedLast30d: async () => ++calls }),
      managementAccountId: PLACE.account,
    });
    expect(calls).toBe(0);
    const { footprintText } = await import("../cli/footprint-view.js");
    expect(footprintText(skipped.inventory).join("\n")).toContain("billing view covers member accounts");
    expect(footprintText(skipped.inventory).join("\n")).not.toContain("bill could not be read in full");
    const failed = await runFootprint(
      input({
        ...sources,
        billedLast30d: () => Promise.reject(new Error("AccessDenied")),
      }),
    );
    expect(footprintText(failed.inventory).filter((line) => line.startsWith("Billed"))).toEqual([
      "Billed over the last 30 days: the bill could not be read in full.",
    ]);
    const empty = await runFootprint(input({ ...sources, billedLast30d: () => Promise.resolve(0) }));
    expect(footprintText(empty.inventory).join("\n")).toContain("Billed over the last 30 days: $0.00.");
    const result = await runFootprint(input({ ...sources, billedLast30d: () => Promise.resolve(-4.25) }));
    expect(result.inventory.totals.usd_billed_last_30d).toBe(0);
    expect(
      footprintText({ ...result.inventory, totals: { ...result.inventory.totals, usd_billed_last_30d: -4.25 } }).join(
        "\n",
      ),
    ).toContain("Billed over the last 30 days: -$4.25.");
  });
});
