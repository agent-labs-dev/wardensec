import {
  DescribeImageScanFindingsCommand,
  DescribeImagesCommand,
  DescribePullThroughCacheRulesCommand,
  DescribeRegistryCommand,
  DescribeRepositoriesCommand,
  type ECRClient,
  GetRegistryScanningConfigurationCommand,
} from "@aws-sdk/client-ecr";
import { DescribeTasksCommand, type ECSClient, ListClustersCommand, ListTasksCommand } from "@aws-sdk/client-ecs";
import type { ClientFactory, ClientScope } from "../aws/clients.js";
import { type BeanstalkClientFactory, type BeanstalkResult, collectBeanstalk } from "../collectors/aws/beanstalk.js";
import {
  collectDataServices,
  type DataServicesClientFactory,
  type DataServicesResult,
} from "../collectors/aws/dataservices.js";
import { type EcrRead, type EcrReadRequest, type EcrReads, readEcr } from "../collectors/aws/ecr.js";
import { collectEcsImages, type EcsImagesResult, type EcsReads } from "../collectors/aws/ecs-images.js";
import {
  collectInspector2,
  type Inspector2Clients,
  type Inspector2Options,
  type Inspector2Result,
  inspectorCoversLambda,
} from "../collectors/aws/inspector2.js";
import {
  collectLambda,
  type LambdaClientFactory,
  type LambdaInput,
  type LambdaResult,
  lambdaPlatformsFromCoverage,
} from "../collectors/aws/lambda.js";
import { collectSsm, type SsmClientFactory, type SsmInput, type SsmResult } from "../collectors/aws/ssm-inventory.js";
import type { PageSink, ScopeContext } from "../collectors/aws/types.js";
import { clientUntil } from "../collectors/aws/until.js";
import type { AccountId, Region } from "../model/primitives.js";
import { inRegionalRegistry, parseImageRef } from "../vulns/images.js";
import { imageReadCalls, SOFTWARE_READ } from "./budgets.js";
import { scanReadPass } from "./scan-read.js";

// The vulnerability scanner's AWS sources, wired to the run's SDK clients. A source that fails records it in its own
// receipt and never stops the next.

export interface VulnClients
  extends Inspector2Clients,
    LambdaClientFactory,
    SsmClientFactory,
    BeanstalkClientFactory,
    DataServicesClientFactory {
  ecr(account: AccountId, region: Region): ECRClient;
  ecs(account: AccountId, region: Region): ECSClient;
}

export function vulnClientsOf(
  clients: Pick<ClientFactory, "client">,
  scopeOf: (account: AccountId, region: Region) => ClientScope,
): VulnClients {
  return {
    inspector2: (a, r) => clients.client("inspector2", scopeOf(a, r)),
    ecr: (a, r) => clients.client("ecr", scopeOf(a, r)),
    ecs: (a, r) => clients.client("ecs", scopeOf(a, r)),
    ssm: (a, r) => clients.client("ssm", scopeOf(a, r)),
    lambda: (a, r) => clients.client("lambda", scopeOf(a, r)),
    beanstalk: (a, r) => clients.client("elasticbeanstalk", scopeOf(a, r)),
    elasticache: (a, r) => clients.client("elasticache", scopeOf(a, r)),
    memorydb: (a, r) => clients.client("memorydb", scopeOf(a, r)),
    opensearch: (a, r) => clients.client("opensearch", scopeOf(a, r)),
    kafka: (a, r) => clients.client("kafka", scopeOf(a, r)),
    mq: (a, r) => clients.client("mq", scopeOf(a, r)),
  };
}

/** The same clients for as long as `signal` stands (collectors/aws/until.ts). */
export function vulnClientsUntil(clients: VulnClients, signal: AbortSignal): VulnClients {
  const until = (service: keyof VulnClients) => (account: AccountId, region: Region) =>
    clientUntil(clients[service](account, region), signal);
  return new Proxy(clients, { get: (_, service) => until(service as keyof VulnClients) });
}

// The ECR port over the SDK (ecr.ts EcrReads).
export function ecrReadsOf(client: ECRClient): EcrReads {
  return {
    describeRegistry: () => scanReadPass("aws_collector", () => client.send(new DescribeRegistryCommand({}))),
    getRegistryScanningConfiguration: () =>
      scanReadPass("aws_collector", () => client.send(new GetRegistryScanningConfigurationCommand({}))),
    describeRepositories: (nextToken) =>
      scanReadPass("aws_collector", () => client.send(new DescribeRepositoriesCommand({ nextToken }))),
    describeImages: (repositoryName, digests, nextToken) =>
      scanReadPass("aws_collector", () =>
        client.send(
          new DescribeImagesCommand({
            repositoryName,
            ...(digests === undefined ? { nextToken } : { imageIds: digests.map((imageDigest) => ({ imageDigest })) }),
          }),
        ),
      ),
    describeImageScanFindings: (repositoryName, imageDigest, nextToken) =>
      scanReadPass("aws_collector", () =>
        client.send(new DescribeImageScanFindingsCommand({ repositoryName, imageId: { imageDigest }, nextToken })),
      ),
    describePullThroughCacheRules: (nextToken) =>
      scanReadPass("aws_collector", () => client.send(new DescribePullThroughCacheRulesCommand({ nextToken }))),
  };
}

// The ECS port over the SDK (ecs-images.ts EcsReads): running tasks only, the answer projected in the collector.
export function ecsReadsOf(client: ECSClient): EcsReads {
  return {
    listClusters: (nextToken) =>
      scanReadPass("aws_collector", () => client.send(new ListClustersCommand({ nextToken }))),
    listTasks: (cluster, nextToken) =>
      scanReadPass("aws_collector", () =>
        client.send(new ListTasksCommand({ cluster, nextToken, desiredStatus: "RUNNING" })),
      ),
    describeTasks: (cluster, tasks) =>
      scanReadPass("aws_collector", () => client.send(new DescribeTasksCommand({ cluster, tasks: [...tasks] }))),
  };
}

type RunningRef = { readonly image?: string | undefined; readonly digest?: string | undefined };

/** Repository to the running digests, for the images that come from this account's own registry in this Region. */
function runningIn(refs: readonly RunningRef[], account: AccountId, region: Region): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  for (const { image, digest } of refs) {
    const ref = parseImageRef(image);
    if (ref === null || digest === undefined || !inRegionalRegistry(ref, account, region)) continue;
    out.set(ref.path, (out.get(ref.path) ?? new Set<string>()).add(digest));
  }
  return out;
}

export interface VulnSourcesInput {
  // The ECR read: the tick's pushed digests, or the daily sweep.
  ecr: Omit<EcrReadRequest, "running" | "maxCalls">;
  // Digests something runs: ECR findings are read for these only.
  running: ReadonlySet<string>;
  // digests this scope's own ECS read found running, joined to `running` before the ECR read.
  runningFrom?: (r: { ecs: EcsImagesResult }) => ReadonlySet<string>;
  // What the cluster's pods run, with the image references: the ECR read starts with these and the ECS tasks' images.
  runningRefs?: readonly RunningRef[];
  // Calls each of the ECR and ECS reads may make. Absent: what runs in the scope decides (budgets.ts SOFTWARE_READ).
  maxCalls?: number;
  inspector?: Inspector2Options;
  ssm?: SsmInput;
  lambda?: LambdaInput;
  // ListFunctions only where Inspector's Lambda coverage does not already give runtime and layers; the covered
  // account's rows are then the coverage's.
  lambdaFromInspector?: boolean;
  // false where the run's own dataservices collector already reads the data services in this scope (the sweep): they
  // are then not read twice, and `dataservices` is absent.
  dataservices?: boolean;
}

export interface VulnSourcesResult {
  inspector2: Inspector2Result;
  ecr: EcrRead;
  ecs: EcsImagesResult;
  ssm: SsmResult;
  lambda: LambdaResult;
  beanstalk: BeanstalkResult;
  dataservices?: DataServicesResult;
  /** set when the Lambda rows came from Inspector's coverage instead of the listing: how many functions it named. */
  lambdaCovered?: { functions: number; unrepresentable: number };
}

/** What ECS runs, then the registry's images and scans, those that run first. */
async function readImageSources(
  ctx: ScopeContext,
  clients: VulnClients,
  region: Region,
  input: VulnSourcesInput,
): Promise<{ ecs: EcsImagesResult; ecr: EcrRead }> {
  // The other sources stop at the deadline and the abort by themselves; these two are told when it is over.
  const expired = () =>
    ctx.signal?.aborted === true || (ctx.budget.deadline_ms !== undefined && ctx.clock.now() >= ctx.budget.deadline_ms);
  const ecs = await collectEcsImages(ecsReadsOf(clients.ecs(ctx.account, region)), {
    maxCalls: input.maxCalls ?? SOFTWARE_READ.calls_max,
    expired,
  });
  const running = new Set([...input.running, ...(input.runningFrom?.({ ecs }) ?? [])]);
  const refs = [...ecs.tasks.flatMap((t) => t.containers), ...(input.runningRefs ?? [])];
  const request = {
    ...input.ecr,
    running,
    runningIn: runningIn(refs, ctx.account, region),
    ...(input.maxCalls === undefined
      ? { maxCalls: imageReadCalls(running.size), callCeiling: SOFTWARE_READ.calls_max }
      : { maxCalls: input.maxCalls }),
  } as EcrReadRequest;
  const ecr = await readEcr(ecrReadsOf(clients.ecr(ctx.account, region)), request, expired);
  return { ecs, ecr };
}

export async function collectVulnSources(
  ctx: ScopeContext,
  clients: VulnClients,
  sink: PageSink,
  input: VulnSourcesInput,
): Promise<VulnSourcesResult> {
  if (ctx.region === "global") throw new RangeError("the vulnerability sources are read per region");
  const region: Region = ctx.region;
  // The three reads that can be long go side by side: a Region with very many Inspector findings must not use up the
  // time in which its images and instances are read.
  const [inspector2, { ecs, ecr }, ssm] = await Promise.all([
    collectInspector2({ clients }, ctx, sink, input.inspector ?? {}),
    readImageSources(ctx, clients, region, input),
    collectSsm(ctx, { clients }, input.ssm ?? {}),
  ]);
  const covers =
    input.lambda?.inspector_covers ??
    (input.lambdaFromInspector === true && inspectorCoversLambda(inspector2, ctx.account));
  let lambda = await collectLambda(ctx, { clients }, { ...input.lambda, inspector_covers: covers });
  let lambdaCovered: VulnSourcesResult["lambdaCovered"];
  if (covers && input.lambdaFromInspector === true) {
    const fromCoverage = lambdaPlatformsFromCoverage(inspector2.coverage, ctx.account);
    lambda = { ...lambda, platforms: fromCoverage.platforms };
    lambdaCovered = { functions: fromCoverage.functions, unrepresentable: fromCoverage.unrepresentable };
  }
  const beanstalk = await collectBeanstalk(ctx, { clients }, sink);
  const dataservices = input.dataservices === false ? undefined : await collectDataServices(ctx, { clients }, sink);
  return {
    inspector2,
    ecr,
    ecs,
    ssm,
    lambda,
    beanstalk,
    ...(dataservices === undefined ? {} : { dataservices }),
    ...(lambdaCovered === undefined ? {} : { lambdaCovered }),
  };
}
