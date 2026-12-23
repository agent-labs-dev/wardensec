import { DescribeImageScanFindingsCommand, DescribeImagesCommand, ECRClient } from "@aws-sdk/client-ecr";
import { DescribeTasksCommand, ECSClient, ListClustersCommand, ListTasksCommand } from "@aws-sdk/client-ecs";
import { ElasticBeanstalkClient } from "@aws-sdk/client-elastic-beanstalk";
import { ElastiCacheClient } from "@aws-sdk/client-elasticache";
import { GetConfigurationCommand, GetDelegatedAdminAccountCommand, Inspector2Client } from "@aws-sdk/client-inspector2";
import { KafkaClient } from "@aws-sdk/client-kafka";
import { LambdaClient, ListFunctionsCommand } from "@aws-sdk/client-lambda";
import { MemoryDBClient } from "@aws-sdk/client-memorydb";
import { MqClient } from "@aws-sdk/client-mq";
import { OpenSearchClient } from "@aws-sdk/client-opensearch";
import { SSMClient } from "@aws-sdk/client-ssm";
import { type AwsClientStub, mockClient } from "aws-sdk-client-mock";
import { afterAll, beforeEach, describe, expect, it } from "vitest";
import { SCANNER_READS } from "../../tools/capabilities/scanner.js";
import { CLIENT_ROUTES, ClientFactory } from "../aws/clients.js";
import { ACCOUNT, HOME_REGION, makeCtx } from "../collectors/aws/__fixtures__/context.js";
import { createRequestHandler } from "../net/http.js";
import { receiptsOf } from "./vuln-sources.js";
import { collectVulnSources, vulnClientsOf } from "./vulns.js";

// the vulnerability collectors (to) called through the run's own ClientFactory, so what reaches AWS is the SDK client
// the factory builds (its region, user agent, retry and route), and every call made is one the capability goldens name,
// and so one the generated boundary and ScannerReads grant.

const RUN_ID = "01J9Q3ZK2M7HX8ABCDEFGHJKMN";
const SECRET = "hunter2-do-not-keep";
const DIGEST = `sha256:${"cd".repeat(32)}`;

// biome-ignore lint/suspicious/noExplicitAny: one stub per SDK client class, of every client type.
type Stub = AwsClientStub<any>;
const CLASSES = {
  inspector2: Inspector2Client,
  ecr: ECRClient,
  ecs: ECSClient,
  ssm: SSMClient,
  lambda: LambdaClient,
  elasticbeanstalk: ElasticBeanstalkClient,
  elasticache: ElastiCacheClient,
  memorydb: MemoryDBClient,
  opensearch: OpenSearchClient,
  kafka: KafkaClient,
  mq: MqClient,
} as const;
const stubs = Object.fromEntries(
  // biome-ignore lint/suspicious/noExplicitAny: mockClient takes any client class.
  Object.entries(CLASSES).map(([k, C]) => [k, mockClient(C as any) as Stub]),
) as Record<keyof typeof CLASSES, Stub>;
afterAll(() => {
  for (const s of Object.values(stubs)) s.restore();
});

// The IAM action of an SDK command, as the goldens spell it.
const PREFIX: Record<keyof typeof CLASSES, string> = {
  inspector2: "inspector2",
  ecr: "ecr",
  ecs: "ecs",
  ssm: "ssm",
  lambda: "lambda",
  elasticbeanstalk: "elasticbeanstalk",
  elasticache: "elasticache",
  memorydb: "memorydb",
  opensearch: "es",
  kafka: "kafka",
  mq: "mq",
};
function actionsCalled(): string[] {
  const out = new Set<string>();
  for (const [k, s] of Object.entries(stubs) as [keyof typeof CLASSES, Stub][]) {
    for (const call of s.calls()) {
      const name = (call.args[0] as object).constructor.name.replace(/Command$/, "").replace(/^MemoryDb/, "");
      out.add(`${PREFIX[k]}:${name}`);
    }
  }
  return [...out].sort();
}

beforeEach(() => {
  for (const s of Object.values(stubs)) {
    s.reset();
    s.onAnyCommand().resolves({});
  }
  stubs.ecs.on(ListClustersCommand).resolves({ clusterArns: [`arn:aws:ecs:${HOME_REGION}:${ACCOUNT}:cluster/web`] });
  stubs.ecs.on(ListTasksCommand).resolves({ taskArns: [`arn:aws:ecs:${HOME_REGION}:${ACCOUNT}:task/web/1`] });
  stubs.ecs.on(DescribeTasksCommand).resolves({
    tasks: [
      {
        taskArn: `arn:aws:ecs:${HOME_REGION}:${ACCOUNT}:task/web/1`,
        clusterArn: `arn:aws:ecs:${HOME_REGION}:${ACCOUNT}:cluster/web`,
        lastStatus: "RUNNING",
        containers: [{ image: "registry.example.invalid/web:1", imageDigest: DIGEST }],
        overrides: { containerOverrides: [{ name: "web", environment: [{ name: "TOKEN", value: SECRET }] }] },
      },
    ],
  });
  stubs.ecr.on(DescribeImagesCommand).resolves({ imageDetails: [] });
  stubs.ecr.on(DescribeImageScanFindingsCommand).resolves({});
  stubs.lambda.on(ListFunctionsCommand).resolves({
    Functions: [
      {
        FunctionArn: `arn:aws:lambda:${HOME_REGION}:${ACCOUNT}:function:orders`,
        Runtime: "python3.8",
        Architectures: ["x86_64"],
        PackageType: "Zip",
        Environment: { Variables: { DB_PASSWORD: SECRET } },
      },
    ],
  });
});

function factory() {
  const clients = new ClientFactory({ runId: RUN_ID as never, requestHandler: createRequestHandler({}) });
  const scopes: string[] = [];
  const v = vulnClientsOf(clients, (account, region) => {
    scopes.push(`${account}|${region}`);
    return { account, region };
  });
  return { clients, v, scopes };
}

describe("the vulnerability sources through the run's ClientFactory", () => {
  async function readSources() {
    const { clients, v } = factory();
    try {
      const t = makeCtx({ region: HOME_REGION });
      const result = await collectVulnSources(t.ctx, v, t.sink, {
        ecr: { mode: "sweep" },
        running: new Set(),
        maxCalls: 50,
      });
      return { result, receipts: receiptsOf(ACCOUNT, HOME_REGION, result) };
    } finally {
      clients.destroy();
    }
  }

  for (const command of [GetConfigurationCommand, GetDelegatedAdminAccountCommand]) {
    it.each([
      ["AccessDeniedException", "denied", "access_denied"],
      ["TimeoutError", "partial", "read_unfinished"],
      ["", "read", ""],
    ])(`${command.name} agrees with its source on %s or confirmed empty`, async (name, state, reason) => {
      if (name) stubs.inspector2.on(command).rejects(Object.assign(new Error(name), { name }));
      const { result, receipts } = await readSources();
      expect(result.inspector2.receipt.status).toBe(name ? "PARTIAL" : "OK");
      expect(result.inspector2.read_complete).toBe(!name);
      expect(receipts.find((r) => r.source === "inspector")).toMatchObject({
        state,
        read_complete: !name,
        gaps: name ? [{ reason, count: 1 }] : [],
      });
    });
  }

  it.each(["failure", "omitted", "stopped"])("accounts for a task detail %s in the images source", async (kind) => {
    const taskArn = `arn:aws:ecs:${HOME_REGION}:${ACCOUNT}:task/web/1`;
    const clusterArn = `arn:aws:ecs:${HOME_REGION}:${ACCOUNT}:cluster/web`;
    const stopped = kind === "stopped";
    stubs.ecs.on(DescribeTasksCommand).resolves({
      tasks: stopped ? [{ taskArn, clusterArn, lastStatus: "STOPPED" }] : [],
      failures: kind === "failure" ? [{ arn: taskArn, reason: "MISSING" }] : [],
    });
    const { result, receipts } = await readSources();
    expect(result.ecs.tasks).toEqual([]);
    expect(receipts.find((r) => r.source === "images")).toMatchObject({
      state: stopped ? "read" : "partial",
      read_complete: stopped,
      gaps: stopped ? [] : [{ reason: "read_unfinished", count: 1 }],
    });
  });

  it("builds every client from the factory, in the scope's account and region, each routed through the scanner proxy", () => {
    const { clients, v, scopes } = factory();
    try {
      const built = [
        v.inspector2(ACCOUNT, HOME_REGION),
        v.ecr(ACCOUNT, HOME_REGION),
        v.ecs(ACCOUNT, HOME_REGION),
        v.ssm(ACCOUNT, HOME_REGION),
        v.lambda(ACCOUNT, HOME_REGION),
        v.beanstalk(ACCOUNT, HOME_REGION),
        v.elasticache(ACCOUNT, HOME_REGION),
        v.memorydb(ACCOUNT, HOME_REGION),
        v.opensearch(ACCOUNT, HOME_REGION),
        v.kafka(ACCOUNT, HOME_REGION),
        v.mq(ACCOUNT, HOME_REGION),
      ];
      expect(built.map((c) => c.constructor.name)).toEqual(Object.values(CLASSES).map((C) => C.name));
      expect(new Set(scopes)).toEqual(new Set([`${ACCOUNT}|${HOME_REGION}`]));
      // The factory's cache: the same scope is the same client.
      expect(v.ecr(ACCOUNT, HOME_REGION)).toBe(built[1]);
      for (const k of Object.keys(CLASSES))
        expect(CLIENT_ROUTES[k as keyof typeof CLASSES].via, k).toBe("proxied-scanner");
    } finally {
      clients.destroy();
    }
  });

  it("calls exactly the reads the capability goldens name, and keeps no environment and no task override", async () => {
    const { clients, v } = factory();
    try {
      const t = makeCtx({ region: HOME_REGION });
      const out = await collectVulnSources(t.ctx, v, t.sink, {
        ecr: { mode: "sweep" },
        running: new Set([DIGEST]),
        maxCalls: 50,
      });
      const golden = new Set(SCANNER_READS.flatMap((r) => r.actions));
      const called = actionsCalled();
      expect(called.filter((a) => !golden.has(a))).toEqual([]);
      for (const a of [
        "inspector2:BatchGetAccountStatus",
        "ecr:DescribeRegistry",
        "ecr:DescribeRepositories",
        "ecs:ListClusters",
        "ecs:ListTasks",
        "ecs:DescribeTasks",
        "ssm:DescribeInstanceInformation",
        "lambda:ListFunctions",
        "elasticbeanstalk:DescribeEnvironments",
        "elasticache:DescribeCacheClusters",
        "memorydb:DescribeClusters",
        "es:ListDomainNames",
        "kafka:ListClustersV2",
        "mq:ListBrokers",
      ])
        expect(called, a).toContain(a);
      // The ECS read lists running tasks only.
      expect(stubs.ecs.commandCalls(ListTasksCommand)[0]?.args[0].input).toMatchObject({ desiredStatus: "RUNNING" });
      expect(out.ecs.tasks).toEqual([
        {
          task: `arn:aws:ecs:${HOME_REGION}:${ACCOUNT}:task/web/1`,
          cluster: `arn:aws:ecs:${HOME_REGION}:${ACCOUNT}:cluster/web`,
          containers: [{ image: "registry.example.invalid/web:1", digest: DIGEST }],
        },
      ]);
      expect(out.lambda.functions.map((f) => f.function_arn)).toEqual([
        `arn:aws:lambda:${HOME_REGION}:${ACCOUNT}:function:orders`,
      ]);
      const everything = JSON.stringify({ out, pages: t.pages });
      expect(everything).not.toContain(SECRET);
      expect(everything).not.toContain("DB_PASSWORD");
      // Every collector with a receipt left one for this account and region.
      for (const r of [out.inspector2, out.ssm, out.lambda, out.beanstalk, out.dataservices])
        expect(r?.receipt).toMatchObject({ account: ACCOUNT, region: HOME_REGION });
    } finally {
      clients.destroy();
    }
  });

  it("refuses the global scope: every source is read per region", async () => {
    const { clients, v } = factory();
    try {
      const t = makeCtx({ region: "global" });
      await expect(
        collectVulnSources(t.ctx, v, t.sink, { ecr: { mode: "sweep" }, running: new Set(), maxCalls: 5 }),
      ).rejects.toThrow(/per region/);
    } finally {
      clients.destroy();
    }
  });
});
