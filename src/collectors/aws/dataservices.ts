import {
  DescribeCacheClustersCommand,
  DescribeReplicationGroupsCommand,
  DescribeServerlessCachesCommand,
  DescribeServiceUpdatesCommand,
  DescribeUpdateActionsCommand,
  type ElastiCacheClient,
} from "@aws-sdk/client-elasticache";
import { type KafkaClient, ListClustersV2Command, ListKafkaVersionsCommand } from "@aws-sdk/client-kafka";
import {
  type MemoryDBClient,
  DescribeClustersCommand as MemoryDbDescribeClustersCommand,
  DescribeServiceUpdatesCommand as MemoryDbDescribeServiceUpdatesCommand,
} from "@aws-sdk/client-memorydb";
import {
  DescribeBrokerCommand,
  DescribeBrokerEngineTypesCommand,
  ListBrokersCommand,
  type MqClient,
} from "@aws-sdk/client-mq";
import { DescribeDomainsCommand, ListDomainNamesCommand, type OpenSearchClient } from "@aws-sdk/client-opensearch";
import { z } from "zod";
import { type AccountId, type ApiName, type IamAction, type Region, sha256Hex } from "../../model/primitives.js";
import { ENDPOINT_REFUSED, ENDPOINT_UNRESOLVED } from "../../model/receipt.js";
import {
  CACHE_PENDING_STATUSES,
  type CacheSecurityUpdate,
  cacheSecurityUpdate,
  isoOf,
  type PendingAwsUpdate,
  type SearchSoftwareUpdate,
  searchSoftwareUpdate,
  updateNameOrNull,
} from "../../vulns/aws-updates.js";
import { type PlatformRaw, platformRaw } from "../../vulns/inventory.js";
import { ReceiptBuilder } from "../receipt.js";
import { awsVersionOrNull } from "./eks-versions.js";
import {
  absorb,
  absorbSingle,
  callOnce,
  FANOUT_HALTING,
  type PageEnvelope,
  type PageSpec,
  type PaginateOutcome,
  paginate,
  type RequestParams,
  rawPage,
  type StopReason,
} from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// dataservices collector (per region): the managed data services beyond RDS.

// The stops paginate.ts records no receipt error for: each is counted as a skipped page.
const UNTRACED_STOPS: ReadonlySet<StopReason> = new Set<StopReason>([
  "PageBudget",
  "ApiBudget",
  "SecondsBudget",
  "ByteBudget",
  "NotForwarded",
]);
export const DATA_PAGE_SIZE = 100;
// ElastiCache DescribeUpdateActions and MemoryDB DescribeServiceUpdates refuse a page over 50
// (InvalidParameterValueException), which failed both reads in every region.
export const DATA_UPDATES_PAGE_SIZE = 50;
// DescribeDomains answers for at most five domains per call.
export const OPENSEARCH_DOMAIN_BATCH = 5;
// DescribeBroker is one call per broker; the scope reads at most this many (the rest is counted).
export const BROKER_DESCRIBE_MAX = 200;

export interface DataServicesClientFactory {
  elasticache(account: AccountId, region: Region): ElastiCacheClient;
  memorydb(account: AccountId, region: Region): MemoryDBClient;
  opensearch(account: AccountId, region: Region): OpenSearchClient;
  kafka(account: AccountId, region: Region): KafkaClient;
  mq(account: AccountId, region: Region): MqClient;
}

export interface DataServicesDeps {
  clients: DataServicesClientFactory;
}

export interface DataServicesCounts {
  cache_clusters: number;
  replication_groups: number;
  serverless_caches: number;
  cache_service_updates: number;
  cache_update_actions: number;
  memorydb_clusters: number;
  memorydb_service_updates: number;
  search_domains: number;
  msk_clusters: number;
  kafka_versions: number;
  brokers: number;
  broker_engine_types: number;
}

export const DATA_SERVICES = ["elasticache", "memorydb", "opensearch", "msk", "mq"] as const;
export type DataService = (typeof DATA_SERVICES)[number];

// A service's first call refused by the egress proxy's allow list (EGRESS_HOST_REFUSED), or whose listed host the proxy
// could not resolve (EGRESS_RESOLVE_FAILED: not every service has a host in every region), names the service as
// not open (model/receipt.ts ENDPOINT_NOT_OPEN). Nothing else does: a busy proxy is a passing state and an address
// refusal is a security signal, so both stay failed reads. The proxy answers EGRESS_RESOLVE_FAILED for a resolver
// that is down too, so the collector holds that gap until another service in the region has answered.
export function endpointNotOpen(
  pages: number,
  hostRefused: boolean | undefined,
  code: string | undefined,
): typeof ENDPOINT_REFUSED | typeof ENDPOINT_UNRESOLVED | null {
  if (pages !== 0) return null;
  if (hostRefused === true) return ENDPOINT_REFUSED;
  return code === "EGRESS_RESOLVE_FAILED" ? ENDPOINT_UNRESOLVED : null;
}

// AWS's own lifecycle word for a version where an API gives one: `active` and `deprecated` from MSK's
// ListKafkaVersions, `active` and `unsupported` from MQ's engine-type listing. null where AWS gives none.
export type EngineLifecycle = "active" | "deprecated" | "unsupported";

export interface DataEngineFact {
  service: DataService;
  // The ARN (an untrusted reference). A cache cluster in a replication group is reported once, as the group.
  resource: string;
  // "elasticache/redis", "memorydb/valkey", "opensearch/opensearch", "msk/kafka", "mq/activemq": the AWS-engine name.
  name: string;
  version: string;
  lifecycle: EngineLifecycle | null;
  // Amazon MQ: a newer engine version is waiting (PendingEngineVersion).
  pending_version: string | null;
}

export interface DataServicesResult extends CollectorResult {
  counts: DataServicesCounts;
  engines: DataEngineFact[];
  // sw.platform rows (aws_engine) for the engines, built through platformRaw.
  platforms: PlatformRaw[];
  // CACHE_SECURITY_UPDATE and SEARCH_SOFTWARE_UPDATE records (V-049).
  pending_updates: PendingAwsUpdate[];
}

// ---- boundary schemas (loose; typed where the collector reads) ----

const Marked = { Marker: z.string().optional() };
const Tokened = { NextToken: z.string().optional() };

const CacheClustersPage = z.looseObject({
  CacheClusters: z
    .array(
      z.looseObject({
        ARN: z.string().optional(),
        Engine: z.string().optional(),
        EngineVersion: z.string().optional(),
        ReplicationGroupId: z.string().optional(),
        CacheClusterId: z.string().optional(),
      }),
    )
    .optional(),
  ...Marked,
});
type CacheClustersPage = z.infer<typeof CacheClustersPage>;
const ReplicationGroupsPage = z.looseObject({
  ReplicationGroups: z
    .array(z.looseObject({ ARN: z.string().optional(), ReplicationGroupId: z.string().optional() }))
    .optional(),
  ...Marked,
});
type ReplicationGroupsPage = z.infer<typeof ReplicationGroupsPage>;
const ServerlessCachesPage = z.looseObject({
  ServerlessCaches: z
    .array(
      z.looseObject({
        ARN: z.string().optional(),
        Engine: z.string().optional(),
        FullEngineVersion: z.string().optional(),
      }),
    )
    .optional(),
  ...Tokened,
});
type ServerlessCachesPage = z.infer<typeof ServerlessCachesPage>;
const CacheServiceUpdatesPage = z.looseObject({
  ServiceUpdates: z
    .array(
      z.looseObject({
        ServiceUpdateName: z.string().optional(),
        ServiceUpdateSeverity: z.string().optional(),
        ServiceUpdateType: z.string().optional(),
        ServiceUpdateStatus: z.string().optional(),
        ServiceUpdateRecommendedApplyByDate: z.unknown().optional(),
        AutoUpdateAfterRecommendedApplyByDate: z.boolean().optional(),
      }),
    )
    .optional(),
  ...Marked,
});
type CacheServiceUpdatesPage = z.infer<typeof CacheServiceUpdatesPage>;
const UpdateActionsPage = z.looseObject({
  UpdateActions: z
    .array(
      z.looseObject({
        ReplicationGroupId: z.string().optional(),
        CacheClusterId: z.string().optional(),
        ServiceUpdateName: z.string().optional(),
        ServiceUpdateSeverity: z.string().optional(),
        ServiceUpdateType: z.string().optional(),
        ServiceUpdateRecommendedApplyByDate: z.unknown().optional(),
        UpdateActionStatus: z.string().optional(),
      }),
    )
    .optional(),
  ...Marked,
});
type UpdateActionsPage = z.infer<typeof UpdateActionsPage>;
const MemoryDbClustersPage = z.looseObject({
  Clusters: z
    .array(
      z.looseObject({
        Name: z.string().optional(),
        ARN: z.string().optional(),
        Engine: z.string().optional(),
        EngineVersion: z.string().optional(),
      }),
    )
    .optional(),
  ...Tokened,
});
type MemoryDbClustersPage = z.infer<typeof MemoryDbClustersPage>;
const MemoryDbUpdatesPage = z.looseObject({
  ServiceUpdates: z
    .array(
      z.looseObject({
        ClusterName: z.string().optional(),
        ServiceUpdateName: z.string().optional(),
        Status: z.string().optional(),
        Type: z.string().optional(),
        AutoUpdateStartDate: z.unknown().optional(),
      }),
    )
    .optional(),
  ...Tokened,
});
type MemoryDbUpdatesPage = z.infer<typeof MemoryDbUpdatesPage>;
const DomainNamesOut = z.looseObject({
  DomainNames: z.array(z.looseObject({ DomainName: z.string().optional() })).optional(),
});
const DomainsOut = z.looseObject({
  DomainStatusList: z
    .array(
      z.looseObject({
        ARN: z.string().optional(),
        EngineVersion: z.string().optional(),
        ServiceSoftwareOptions: z
          .looseObject({
            CurrentVersion: z.string().optional(),
            NewVersion: z.string().optional(),
            UpdateAvailable: z.boolean().optional(),
            UpdateStatus: z.string().optional(),
            AutomatedUpdateDate: z.unknown().optional(),
          })
          .optional(),
      }),
    )
    .optional(),
});
type DomainsOut = z.infer<typeof DomainsOut>;
const MskClustersPage = z.looseObject({
  ClusterInfoList: z
    .array(
      z.looseObject({
        ClusterArn: z.string().optional(),
        ClusterType: z.string().optional(),
        Provisioned: z
          .looseObject({
            CurrentBrokerSoftwareInfo: z.looseObject({ KafkaVersion: z.string().optional() }).optional(),
          })
          .optional(),
      }),
    )
    .optional(),
  ...Tokened,
});
type MskClustersPage = z.infer<typeof MskClustersPage>;
const KafkaVersionsPage = z.looseObject({
  KafkaVersions: z.array(z.looseObject({ Version: z.string().optional(), Status: z.string().optional() })).optional(),
  ...Tokened,
});
type KafkaVersionsPage = z.infer<typeof KafkaVersionsPage>;
const BrokersPage = z.looseObject({
  BrokerSummaries: z
    .array(z.looseObject({ BrokerId: z.string().optional(), BrokerArn: z.string().optional() }))
    .optional(),
  ...Tokened,
});
type BrokersPage = z.infer<typeof BrokersPage>;
const BrokerOut = z.looseObject({
  BrokerArn: z.string().optional(),
  EngineType: z.string().optional(),
  EngineVersion: z.string().optional(),
  PendingEngineVersion: z.string().optional(),
});
type BrokerOut = z.infer<typeof BrokerOut>;
const BrokerEngineTypesPage = z.looseObject({
  BrokerEngineTypes: z
    .array(
      z.looseObject({
        EngineType: z.string().optional(),
        EngineVersions: z.array(z.looseObject({ Name: z.string().optional() })).optional(),
      }),
    )
    .optional(),
  ...Tokened,
});
type BrokerEngineTypesPage = z.infer<typeof BrokerEngineTypesPage>;

// ---- closed tables and small projections ----

const CACHE_ENGINES: ReadonlySet<string> = new Set(["redis", "memcached", "valkey"]);
const MEMORYDB_ENGINES: ReadonlySet<string> = new Set(["redis", "valkey"]);
const MQ_ENGINES: Readonly<Record<string, string>> = { ACTIVEMQ: "activemq", RABBITMQ: "rabbitmq" };
const SEVERITIES = ["critical", "important", "medium", "low"] as const;

function closed<T extends string>(list: readonly T[], v: unknown): T | null {
  return typeof v === "string" && (list as readonly string[]).includes(v) ? (v as T) : null;
}

function arnOrNull(v: unknown, service: string): string | null {
  return typeof v === "string" && v.length <= 512 && v.startsWith(`arn:aws:${service}:`) ? v : null;
}

// An OpenSearch domain name: a lower-case letter, then lower-case letters, digits and "-", 3 to 28 characters.
function domainNameOk(v: unknown): v is string {
  if (typeof v !== "string" || v.length < 3 || v.length > 28) return false;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    const letter = c >= 0x61 && c <= 0x7a;
    if (i === 0 ? !letter : !(letter || (c >= 0x30 && c <= 0x39) || c === 0x2d)) return false;
  }
  return true;
}

// "OpenSearch_2.11" and "Elasticsearch_7.10": AWS's engine and version in one word, matched by prefix.
export function searchEngine(engineVersion: unknown): { name: string; version: string } | null {
  if (typeof engineVersion !== "string") return null;
  for (const [prefix, name] of [
    ["OpenSearch_", "opensearch/opensearch"],
    ["Elasticsearch_", "opensearch/elasticsearch"],
  ] as const) {
    if (engineVersion.startsWith(prefix)) {
      const version = awsVersionOrNull(engineVersion.slice(prefix.length));
      return version === null ? null : { name, version };
    }
  }
  return null;
}

export async function collectDataServices(
  ctx: ScopeContext,
  deps: DataServicesDeps,
  sink: PageSink,
): Promise<DataServicesResult> {
  if (ctx.region === "global")
    throw new RangeError("dataservices collector runs per region, never on the global scope");
  const region: Region = ctx.region;
  const receipt = new ReceiptBuilder("dataservices", { account: ctx.account, region }, ctx.clock);
  const pageNo = new Map<ApiName, number>();
  const counts: DataServicesCounts = {
    cache_clusters: 0,
    replication_groups: 0,
    serverless_caches: 0,
    cache_service_updates: 0,
    cache_update_actions: 0,
    memorydb_clusters: 0,
    memorydb_service_updates: 0,
    search_domains: 0,
    msk_clusters: 0,
    kafka_versions: 0,
    brokers: 0,
    broker_engine_types: 0,
  };
  const engines: DataEngineFact[] = [];
  const platforms: PlatformRaw[] = [];
  const pendingUpdates: PendingAwsUpdate[] = [];
  let halted: StopReason | undefined;

  const emit = async <O>(api: ApiName, request: RequestParams, env: PageEnvelope<O>): Promise<void> => {
    const n = (pageNo.get(api) ?? 0) + 1;
    pageNo.set(api, n);
    await sink(rawPage("dataservices", ctx, { api, request }, { ...env, page: n }));
  };
  const budgetLeft = (): boolean => {
    if (ctx.budget.api_calls.remaining > 0) return true;
    receipt.partial("BudgetExhausted");
    receipt.undrained();
    halted = "ApiBudget";
    return false;
  };
  // A stop that writes no receipt error (a budget, a cap) leaves at least one page of its read unread, and says so: the
  // receipt's reason names only the highest-ranked partial, so without this count a part cut short beside another
  // part's denial would read as read in full (run/vulns-view.ts partStatus).
  const untraced = (stop: StopReason | undefined): void => {
    if (stop !== undefined && UNTRACED_STOPS.has(stop)) receipt.pagesSkipped(1);
  };
  const reject = (api: ApiName, code: string): void => {
    receipt.error(api, code);
    receipt.undrained();
  };
  const shut = new Set<DataService>();
  const opened = new Set<DataService>();
  const declare = (service: DataService, code: string): void => {
    receipt.declared({
      code,
      subject: service,
      counted: 1,
      total: 1,
      members_hash: sha256Hex(service),
      region,
    });
  };
  // A host with no address is a gap only once the proxy's resolver answered for another service in this region;
  // until then each such read is held, and with no answer at all each stays a failed read.
  let answered = false;
  const held: { service: DataService; fail: () => void }[] = [];
  // The service's first answer decides whether its host is open; the call and code stay in the receipt's errors.
  const notOpen = (
    service: DataService,
    pages: number,
    hostRefused: boolean | undefined,
    errCode: string | undefined,
    fail: () => void,
  ): boolean => {
    if (pages > 0) answered = true;
    const first = !opened.has(service);
    opened.add(service);
    const code = first ? endpointNotOpen(pages, hostRefused, errCode) : null;
    if (code === null) return false;
    shut.add(service);
    if (code === ENDPOINT_UNRESOLVED) held.push({ service, fail });
    else declare(service, code);
    return true;
  };
  // One paginated read.
  const list = async <O extends object>(
    service: DataService,
    spec: PageSpec<O>,
    action: IamAction,
    onPage: (env: PageEnvelope<O>) => void | Promise<void>,
  ): Promise<boolean> => {
    if (shut.has(service)) return false;
    if (halted !== undefined || !budgetLeft()) {
      receipt.pagesSkipped(1);
      return false;
    }
    const outcome: PaginateOutcome = await paginate(ctx, receipt, spec, onPage);
    const fail = (): void => {
      absorb(receipt, outcome, { action });
      untraced(outcome.stop);
    };
    if (notOpen(service, outcome.pages, outcome.hostRefused, outcome.code, fail)) return false;
    fail();
    if (outcome.stop === "ApiBudget") halted = outcome.stop;
    return outcome.stop === undefined;
  };
  const addEngine = (fact: DataEngineFact): void => {
    engines.push(fact);
    const row = platformRaw({
      resource: fact.resource,
      identity_class: "aws_engine",
      name: fact.name,
      version: fact.version,
      reported_by: "aws",
    });
    if (row !== null) platforms.push(row);
  };
  const maxRecords: RequestParams = { MaxRecords: DATA_PAGE_SIZE };
  const maxResults: RequestParams = { MaxResults: DATA_PAGE_SIZE };

  // ---------------- ElastiCache ----
  {
    const client = deps.clients.elasticache(ctx.account, region);
    const bucket = `elasticache/${ctx.account}/${region}`;
    const groupArn = new Map<string, string>();
    const clusterArn = new Map<string, string>();
    const clusters: { arn: string; group: string | undefined; engine: string; version: string }[] = [];

    await list<ReplicationGroupsPage>(
      "elasticache",
      {
        api: "elasticache:DescribeReplicationGroups",
        bucket,
        request: maxRecords,
        send: async (m) =>
          ReplicationGroupsPage.parse(
            await client.send(new DescribeReplicationGroupsCommand({ MaxRecords: DATA_PAGE_SIZE, Marker: m })),
          ),
        nextToken: (o) => o.Marker,
        items: (o) => o.ReplicationGroups?.length ?? 0,
        body: (o) => ({
          ReplicationGroups: (o.ReplicationGroups ?? []).flatMap((g) => {
            const arn = arnOrNull(g.ARN, "elasticache");
            return arn === null ? [] : [{ ARN: arn }];
          }),
        }),
      },
      "elasticache:DescribeReplicationGroups",
      async (env) => {
        for (const g of env.out.ReplicationGroups ?? []) {
          counts.replication_groups += 1;
          const arn = arnOrNull(g.ARN, "elasticache");
          if (arn !== null && g.ReplicationGroupId !== undefined) groupArn.set(g.ReplicationGroupId, arn);
        }
        await emit("elasticache:DescribeReplicationGroups", maxRecords, env);
      },
    );
    await list<CacheClustersPage>(
      "elasticache",
      {
        api: "elasticache:DescribeCacheClusters",
        bucket,
        request: maxRecords,
        send: async (m) =>
          CacheClustersPage.parse(
            await client.send(new DescribeCacheClustersCommand({ MaxRecords: DATA_PAGE_SIZE, Marker: m })),
          ),
        nextToken: (o) => o.Marker,
        items: (o) => o.CacheClusters?.length ?? 0,
        body: (o) => ({
          CacheClusters: (o.CacheClusters ?? []).flatMap((c) => {
            const arn = arnOrNull(c.ARN, "elasticache");
            const version = awsVersionOrNull(c.EngineVersion);
            return arn === null || version === null || c.Engine === undefined || !CACHE_ENGINES.has(c.Engine)
              ? []
              : [{ ARN: arn, Engine: c.Engine, EngineVersion: version }];
          }),
        }),
      },
      "elasticache:DescribeCacheClusters",
      async (env) => {
        for (const c of env.out.CacheClusters ?? []) {
          counts.cache_clusters += 1;
          const arn = arnOrNull(c.ARN, "elasticache");
          const version = awsVersionOrNull(c.EngineVersion);
          if (arn === null || version === null || c.Engine === undefined || !CACHE_ENGINES.has(c.Engine)) {
            reject("elasticache:DescribeCacheClusters", "EngineRejected");
            continue;
          }
          if (c.CacheClusterId !== undefined) clusterArn.set(c.CacheClusterId, arn);
          clusters.push({ arn, group: c.ReplicationGroupId, engine: c.Engine, version });
        }
        await emit("elasticache:DescribeCacheClusters", maxRecords, env);
      },
    );
    await list<ServerlessCachesPage>(
      "elasticache",
      {
        api: "elasticache:DescribeServerlessCaches",
        bucket,
        request: maxResults,
        send: async (t) =>
          ServerlessCachesPage.parse(
            await client.send(new DescribeServerlessCachesCommand({ MaxResults: DATA_PAGE_SIZE, NextToken: t })),
          ),
        nextToken: (o) => o.NextToken,
        items: (o) => o.ServerlessCaches?.length ?? 0,
        body: (o) => ({
          ServerlessCaches: (o.ServerlessCaches ?? []).flatMap((c) => {
            const arn = arnOrNull(c.ARN, "elasticache");
            const version = awsVersionOrNull(c.FullEngineVersion);
            return arn === null || version === null || c.Engine === undefined || !CACHE_ENGINES.has(c.Engine)
              ? []
              : [{ ARN: arn, Engine: c.Engine, FullEngineVersion: version }];
          }),
        }),
      },
      "elasticache:DescribeServerlessCaches",
      async (env) => {
        for (const c of env.out.ServerlessCaches ?? []) {
          counts.serverless_caches += 1;
          const arn = arnOrNull(c.ARN, "elasticache");
          const version = awsVersionOrNull(c.FullEngineVersion);
          if (arn === null || version === null || c.Engine === undefined || !CACHE_ENGINES.has(c.Engine)) {
            reject("elasticache:DescribeServerlessCaches", "EngineRejected");
            continue;
          }
          addEngine({
            service: "elasticache",
            resource: arn,
            name: `elasticache/${c.Engine}`,
            version,
            lifecycle: null,
            pending_version: null,
          });
        }
        await emit("elasticache:DescribeServerlessCaches", maxResults, env);
      },
    );
    // A node cluster in a replication group is reported once, as the group, by the first member in ARN order.
    const reported = new Set<string>();
    for (const c of clusters.sort((a, b) => (a.arn < b.arn ? -1 : 1))) {
      const group = c.group === undefined ? undefined : groupArn.get(c.group);
      const resource = group ?? c.arn;
      if (reported.has(resource)) continue;
      reported.add(resource);
      addEngine({
        service: "elasticache",
        resource,
        name: `elasticache/${c.engine}`,
        version: c.version,
        lifecycle: null,
        pending_version: null,
      });
    }

    // Service updates (AWS's severity, type and apply-by date) and the update actions that say which resource still
    // needs which update. Only security updates not yet applied are records.
    const autoUpdate = new Map<string, boolean>();
    const updatesRequest: RequestParams = { Filter: "available", MaxRecords: DATA_PAGE_SIZE };
    await list<CacheServiceUpdatesPage>(
      "elasticache",
      {
        api: "elasticache:DescribeServiceUpdates",
        bucket,
        request: updatesRequest,
        send: async (m) =>
          CacheServiceUpdatesPage.parse(
            await client.send(
              new DescribeServiceUpdatesCommand({
                ServiceUpdateStatus: ["available"],
                MaxRecords: DATA_PAGE_SIZE,
                Marker: m,
              }),
            ),
          ),
        nextToken: (o) => o.Marker,
        items: (o) => o.ServiceUpdates?.length ?? 0,
        body: (o) => ({
          ServiceUpdates: (o.ServiceUpdates ?? []).flatMap((u) => {
            const name = updateNameOrNull(u.ServiceUpdateName);
            return name === null
              ? []
              : [
                  {
                    ServiceUpdateName: name,
                    Severity: closed(SEVERITIES, u.ServiceUpdateSeverity),
                    Type: closed(["security-update"], u.ServiceUpdateType),
                    RecommendedApplyBy: isoOf(u.ServiceUpdateRecommendedApplyByDate),
                    AutoUpdateAfterRecommendedApplyBy: u.AutoUpdateAfterRecommendedApplyByDate ?? null,
                  },
                ];
          }),
        }),
      },
      "elasticache:DescribeServiceUpdates",
      async (env) => {
        for (const u of env.out.ServiceUpdates ?? []) {
          counts.cache_service_updates += 1;
          const name = updateNameOrNull(u.ServiceUpdateName);
          if (name !== null && typeof u.AutoUpdateAfterRecommendedApplyByDate === "boolean") {
            autoUpdate.set(name, u.AutoUpdateAfterRecommendedApplyByDate);
          }
        }
        await emit("elasticache:DescribeServiceUpdates", updatesRequest, env);
      },
    );
    // AWS takes UpdateActionStatus only beside ServiceUpdateName (InvalidParameterCombinationException in every region):
    // the pending statuses are kept here by actionRecord, and a finished action is read and dropped.
    const actionsRequest: RequestParams = { Filter: "available", MaxRecords: DATA_UPDATES_PAGE_SIZE };
    await list<UpdateActionsPage>(
      "elasticache",
      {
        api: "elasticache:DescribeUpdateActions",
        bucket,
        request: actionsRequest,
        send: async (m) =>
          UpdateActionsPage.parse(
            await client.send(
              new DescribeUpdateActionsCommand({
                ServiceUpdateStatus: ["available"],
                MaxRecords: DATA_UPDATES_PAGE_SIZE,
                Marker: m,
              }),
            ),
          ),
        nextToken: (o) => o.Marker,
        items: (o) => o.UpdateActions?.length ?? 0,
        body: (o) => ({
          UpdateActions: (o.UpdateActions ?? []).flatMap((a) => {
            const rec = actionRecord(a, groupArn, clusterArn, autoUpdate);
            return rec === null ? [] : [rec];
          }),
        }),
      },
      "elasticache:DescribeUpdateActions",
      async (env) => {
        for (const a of env.out.UpdateActions ?? []) {
          // Counted as the old status filter counted: pending actions only, never the finished ones now read.
          if (CACHE_PENDING_STATUSES.some((s) => s === a.UpdateActionStatus)) counts.cache_update_actions += 1;
          const rec = actionRecord(a, groupArn, clusterArn, autoUpdate);
          if (rec !== null) pendingUpdates.push(rec);
        }
        await emit("elasticache:DescribeUpdateActions", actionsRequest, env);
      },
    );
  }

  // ---------------- MemoryDB ----
  {
    const client = deps.clients.memorydb(ctx.account, region);
    const bucket = `memorydb/${ctx.account}/${region}`;
    const arnByName = new Map<string, string>();
    await list<MemoryDbClustersPage>(
      "memorydb",
      {
        api: "memorydb:DescribeClusters",
        bucket,
        request: maxResults,
        send: async (t) =>
          MemoryDbClustersPage.parse(
            await client.send(new MemoryDbDescribeClustersCommand({ MaxResults: DATA_PAGE_SIZE, NextToken: t })),
          ),
        nextToken: (o) => o.NextToken,
        items: (o) => o.Clusters?.length ?? 0,
        body: (o) => ({
          Clusters: (o.Clusters ?? []).flatMap((c) => {
            const arn = arnOrNull(c.ARN, "memorydb");
            const version = awsVersionOrNull(c.EngineVersion);
            return arn === null || version === null || c.Engine === undefined || !MEMORYDB_ENGINES.has(c.Engine)
              ? []
              : [{ ARN: arn, Engine: c.Engine, EngineVersion: version }];
          }),
        }),
      },
      "memorydb:DescribeClusters",
      async (env) => {
        for (const c of env.out.Clusters ?? []) {
          counts.memorydb_clusters += 1;
          const arn = arnOrNull(c.ARN, "memorydb");
          const version = awsVersionOrNull(c.EngineVersion);
          if (arn === null || version === null || c.Engine === undefined || !MEMORYDB_ENGINES.has(c.Engine)) {
            reject("memorydb:DescribeClusters", "EngineRejected");
            continue;
          }
          if (c.Name !== undefined) arnByName.set(c.Name, arn);
          addEngine({
            service: "memorydb",
            resource: arn,
            name: `memorydb/${c.Engine}`,
            version,
            lifecycle: null,
            pending_version: null,
          });
        }
        await emit("memorydb:DescribeClusters", maxResults, env);
      },
    );
    const request: RequestParams = { Filter: "available", MaxResults: DATA_UPDATES_PAGE_SIZE };
    await list<MemoryDbUpdatesPage>(
      "memorydb",
      {
        api: "memorydb:DescribeServiceUpdates",
        bucket,
        request,
        send: async (t) =>
          MemoryDbUpdatesPage.parse(
            await client.send(
              new MemoryDbDescribeServiceUpdatesCommand({
                Status: ["available", "scheduled"],
                MaxResults: DATA_UPDATES_PAGE_SIZE,
                NextToken: t,
              }),
            ),
          ),
        nextToken: (o) => o.NextToken,
        items: (o) => o.ServiceUpdates?.length ?? 0,
        body: (o) => ({
          ServiceUpdates: (o.ServiceUpdates ?? []).flatMap((u) => {
            const rec = memoryDbRecord(u, arnByName);
            return rec === null ? [] : [rec];
          }),
        }),
      },
      "memorydb:DescribeServiceUpdates",
      async (env) => {
        for (const u of env.out.ServiceUpdates ?? []) {
          counts.memorydb_service_updates += 1;
          const rec = memoryDbRecord(u, arnByName);
          if (rec !== null) pendingUpdates.push(rec);
        }
        await emit("memorydb:DescribeServiceUpdates", request, env);
      },
    );
  }

  // ---------------- OpenSearch ----
  {
    const client = deps.clients.opensearch(ctx.account, region);
    const bucket = `opensearch/${ctx.account}/${region}`;
    const names: string[] = [];
    if (halted === undefined && budgetLeft()) {
      const r = await callOnce<z.infer<typeof DomainNamesOut>>(ctx, receipt, {
        api: "opensearch:ListDomainNames",
        bucket,
        request: {},
        send: async () => DomainNamesOut.parse(await client.send(new ListDomainNamesCommand({}))),
        body: (o) => ({ DomainCount: (o.DomainNames ?? []).length }),
      });
      if (r.ok) {
        answered = true;
        for (const d of r.env.out.DomainNames ?? []) {
          if (domainNameOk(d.DomainName)) names.push(d.DomainName);
          else reject("opensearch:ListDomainNames", "DomainNameRejected");
        }
        names.sort();
        await emit("opensearch:ListDomainNames", {}, r.env);
      } else {
        const fail = (): void => {
          absorbSingle(receipt, r, { action: "opensearch:ListDomainNames" });
          untraced(r.stop);
        };
        if (!notOpen("opensearch", 0, r.hostRefused, r.code, fail)) fail();
      }
    } else receipt.pagesSkipped(1);
    for (let at = 0; at < names.length; at += OPENSEARCH_DOMAIN_BATCH) {
      const batch = names.slice(at, at + OPENSEARCH_DOMAIN_BATCH);
      if (halted !== undefined || !budgetLeft()) {
        receipt.pagesSkipped(Math.ceil((names.length - at) / OPENSEARCH_DOMAIN_BATCH));
        break;
      }
      const r = await callOnce<DomainsOut>(ctx, receipt, {
        api: "opensearch:DescribeDomains",
        bucket,
        request: {},
        send: async () => DomainsOut.parse(await client.send(new DescribeDomainsCommand({ DomainNames: batch }))),
        body: (o) => ({ Domains: (o.DomainStatusList ?? []).flatMap((d) => domainProjection(d) ?? []) }),
      });
      if (r.ok) {
        for (const d of r.env.out.DomainStatusList ?? []) {
          counts.search_domains += 1;
          const p = domainProjection(d);
          if (p === null) {
            reject("opensearch:DescribeDomains", "DomainRejected");
            continue;
          }
          const engine = searchEngine(d.EngineVersion);
          if (engine !== null) {
            addEngine({
              service: "opensearch",
              resource: p.ARN,
              name: engine.name,
              version: engine.version,
              lifecycle: null,
              pending_version: null,
            });
          }
          const so = d.ServiceSoftwareOptions;
          const rec = searchSoftwareUpdate({
            resource: p.ARN,
            update_available: so?.UpdateAvailable,
            update_status: so?.UpdateStatus,
            current_version: so?.CurrentVersion,
            new_version: so?.NewVersion,
            automated_update_date: so?.AutomatedUpdateDate,
          });
          if (rec !== null) pendingUpdates.push(rec);
        }
        await emit("opensearch:DescribeDomains", {}, r.env);
        continue;
      }
      absorbSingle(receipt, r, { action: "opensearch:DescribeDomains" });
      untraced(r.stop);
      if (FANOUT_HALTING.has(r.stop)) {
        receipt.pagesSkipped(Math.ceil((names.length - at) / OPENSEARCH_DOMAIN_BATCH) - 1);
        break;
      }
    }
  }

  // ---------------- MSK ----
  {
    const client = deps.clients.kafka(ctx.account, region);
    const bucket = `msk/${ctx.account}/${region}`;
    const status = new Map<string, EngineLifecycle>();
    const found: { arn: string; version: string }[] = [];
    await list<MskClustersPage>(
      "msk",
      {
        api: "kafka:ListClustersV2",
        bucket,
        request: maxResults,
        send: async (t) =>
          MskClustersPage.parse(
            await client.send(new ListClustersV2Command({ MaxResults: DATA_PAGE_SIZE, NextToken: t })),
          ),
        nextToken: (o) => o.NextToken,
        items: (o) => o.ClusterInfoList?.length ?? 0,
        body: (o) => ({
          ClusterInfoList: (o.ClusterInfoList ?? []).flatMap((c) => {
            const arn = arnOrNull(c.ClusterArn, "kafka");
            return arn === null
              ? []
              : [
                  {
                    ClusterArn: arn,
                    ClusterType: closed(["PROVISIONED", "SERVERLESS"], c.ClusterType),
                    KafkaVersion: awsVersionOrNull(c.Provisioned?.CurrentBrokerSoftwareInfo?.KafkaVersion),
                  },
                ];
          }),
        }),
      },
      "kafka:ListClustersV2",
      async (env) => {
        for (const c of env.out.ClusterInfoList ?? []) {
          counts.msk_clusters += 1;
          const arn = arnOrNull(c.ClusterArn, "kafka");
          if (arn === null) {
            reject("kafka:ListClustersV2", "ClusterArnRejected");
            continue;
          }
          // A serverless cluster has no broker software version to report.
          if (c.ClusterType === "SERVERLESS") continue;
          const version = awsVersionOrNull(c.Provisioned?.CurrentBrokerSoftwareInfo?.KafkaVersion);
          if (version === null) {
            reject("kafka:ListClustersV2", "KafkaVersionRejected");
            continue;
          }
          found.push({ arn, version });
        }
        await emit("kafka:ListClustersV2", maxResults, env);
      },
    );
    // The versions AWS still lists, with its own ACTIVE or DEPRECATED. Read only when a cluster needs it.
    if (found.length > 0) {
      await list<KafkaVersionsPage>(
        "msk",
        {
          api: "kafka:ListKafkaVersions",
          bucket,
          request: maxResults,
          send: async (t) =>
            KafkaVersionsPage.parse(
              await client.send(new ListKafkaVersionsCommand({ MaxResults: DATA_PAGE_SIZE, NextToken: t })),
            ),
          nextToken: (o) => o.NextToken,
          items: (o) => o.KafkaVersions?.length ?? 0,
          body: (o) => ({
            KafkaVersions: (o.KafkaVersions ?? []).flatMap((v) => {
              const version = awsVersionOrNull(v.Version);
              return version === null ? [] : [{ Version: version, Status: closed(["ACTIVE", "DEPRECATED"], v.Status) }];
            }),
          }),
        },
        "kafka:ListKafkaVersions",
        async (env) => {
          for (const v of env.out.KafkaVersions ?? []) {
            counts.kafka_versions += 1;
            const version = awsVersionOrNull(v.Version);
            if (version === null) continue;
            if (v.Status === "ACTIVE") status.set(version, "active");
            else if (v.Status === "DEPRECATED") status.set(version, "deprecated");
          }
          await emit("kafka:ListKafkaVersions", maxResults, env);
        },
      );
    }
    for (const c of found.sort((a, b) => (a.arn < b.arn ? -1 : 1))) {
      addEngine({
        service: "msk",
        resource: c.arn,
        name: "msk/kafka",
        version: c.version,
        lifecycle: status.get(c.version) ?? null,
        pending_version: null,
      });
    }
  }

  // ---------------- Amazon MQ ----
  {
    const client = deps.clients.mq(ctx.account, region);
    const bucket = `mq/${ctx.account}/${region}`;
    const ids: string[] = [];
    await list<BrokersPage>(
      "mq",
      {
        api: "mq:ListBrokers",
        bucket,
        request: maxResults,
        send: async (t) =>
          BrokersPage.parse(await client.send(new ListBrokersCommand({ MaxResults: DATA_PAGE_SIZE, NextToken: t }))),
        nextToken: (o) => o.NextToken,
        items: (o) => o.BrokerSummaries?.length ?? 0,
        body: (o) => ({
          BrokerSummaries: (o.BrokerSummaries ?? []).flatMap((b) => {
            const arn = arnOrNull(b.BrokerArn, "mq");
            return arn === null ? [] : [{ BrokerArn: arn }];
          }),
        }),
      },
      "mq:ListBrokers",
      async (env) => {
        for (const b of env.out.BrokerSummaries ?? []) {
          counts.brokers += 1;
          if (typeof b.BrokerId === "string" && b.BrokerId.length > 0 && b.BrokerId.length <= 64) ids.push(b.BrokerId);
          else reject("mq:ListBrokers", "BrokerIdRejected");
        }
        await emit("mq:ListBrokers", maxResults, env);
      },
    );
    ids.sort();
    const described: { arn: string; type: string; version: string; pending: string | null }[] = [];
    let skipped = 0;
    for (const [i, id] of ids.entries()) {
      if (i >= BROKER_DESCRIBE_MAX) {
        skipped = ids.length - i;
        receipt.error("mq:DescribeBroker", "BrokerDescribeCapped");
        receipt.undrained();
        receipt.pagesSkipped(skipped);
        break;
      }
      if (halted !== undefined || !budgetLeft()) {
        receipt.pagesSkipped(ids.length - i);
        break;
      }
      const r = await callOnce<BrokerOut>(ctx, receipt, {
        api: "mq:DescribeBroker",
        bucket,
        request: {},
        send: async () => BrokerOut.parse(await client.send(new DescribeBrokerCommand({ BrokerId: id }))),
        // The answer also holds user names, configurations, logs and tags: none of it is kept.
        body: (o) => ({
          BrokerArn: arnOrNull(o.BrokerArn, "mq"),
          EngineType: closed(["ACTIVEMQ", "RABBITMQ"], o.EngineType),
          EngineVersion: awsVersionOrNull(o.EngineVersion),
          PendingEngineVersion: awsVersionOrNull(o.PendingEngineVersion),
        }),
      });
      if (r.ok) {
        const o = r.env.out;
        const arn = arnOrNull(o.BrokerArn, "mq");
        const type = o.EngineType === undefined ? undefined : MQ_ENGINES[o.EngineType];
        const version = awsVersionOrNull(o.EngineVersion);
        if (arn === null || type === undefined || version === null) reject("mq:DescribeBroker", "BrokerRejected");
        else described.push({ arn, type, version, pending: awsVersionOrNull(o.PendingEngineVersion) });
        await emit("mq:DescribeBroker", {}, r.env);
        continue;
      }
      absorbSingle(receipt, r, { action: "mq:DescribeBroker" });
      untraced(r.stop);
      if (FANOUT_HALTING.has(r.stop)) {
        receipt.pagesSkipped(ids.length - i - 1);
        break;
      }
    }
    // The versions AWS supports for each engine type in use.
    const supported = new Map<string, Set<string>>();
    for (const type of [...new Set(described.map((d) => d.type))].sort()) {
      const request: RequestParams = { EngineType: type.toUpperCase(), MaxResults: DATA_PAGE_SIZE };
      const ok = await list<BrokerEngineTypesPage>(
        "mq",
        {
          api: "mq:DescribeBrokerEngineTypes",
          bucket,
          request,
          send: async (t) =>
            BrokerEngineTypesPage.parse(
              await client.send(
                new DescribeBrokerEngineTypesCommand({
                  EngineType: type.toUpperCase(),
                  MaxResults: DATA_PAGE_SIZE,
                  NextToken: t,
                }),
              ),
            ),
          nextToken: (o) => o.NextToken,
          items: (o) => (o.BrokerEngineTypes ?? []).reduce((n, e) => n + (e.EngineVersions?.length ?? 0), 0),
          body: (o) => ({
            BrokerEngineTypes: (o.BrokerEngineTypes ?? []).map((e) => ({
              EngineType: closed(["ACTIVEMQ", "RABBITMQ"], e.EngineType),
              EngineVersions: (e.EngineVersions ?? []).flatMap((v) => awsVersionOrNull(v.Name) ?? []),
            })),
          }),
        },
        "mq:DescribeBrokerEngineTypes",
        async (env) => {
          for (const e of env.out.BrokerEngineTypes ?? []) {
            counts.broker_engine_types += 1;
            const t = e.EngineType === undefined ? undefined : MQ_ENGINES[e.EngineType];
            if (t === undefined) continue;
            const set = supported.get(t) ?? new Set<string>();
            for (const v of e.EngineVersions ?? []) {
              const version = awsVersionOrNull(v.Name);
              if (version !== null) set.add(version);
            }
            supported.set(t, set);
          }
          await emit("mq:DescribeBrokerEngineTypes", request, env);
        },
      );
      if (!ok) supported.delete(type);
    }
    for (const b of described.sort((a, c) => (a.arn < c.arn ? -1 : 1))) {
      const set = supported.get(b.type);
      addEngine({
        service: "mq",
        resource: b.arn,
        name: `mq/${b.type}`,
        version: b.version,
        // Unread listing is not "unsupported".
        lifecycle: set === undefined ? null : set.has(b.version) ? "active" : "unsupported",
        pending_version: b.pending,
      });
    }
  }

  for (const h of held) {
    if (answered) declare(h.service, ENDPOINT_UNRESOLVED);
    else h.fail();
  }
  engines.sort((a, b) => (a.resource < b.resource ? -1 : 1));
  platforms.sort((a, b) => (a.resource < b.resource ? -1 : 1));
  pendingUpdates.sort((a, b) => (key(a) < key(b) ? -1 : 1));
  return { receipt: receipt.finish(), counts, engines, platforms, pending_updates: pendingUpdates };
}

function key(u: PendingAwsUpdate): string {
  return `${u.check}\u0000${u.resource}\u0000${"update_name" in u ? u.update_name : ""}`;
}

// A pending update action as a record.
function actionRecord(
  a: UpdateActionsPage["UpdateActions"] extends (infer E)[] | undefined ? E : never,
  groupArn: ReadonlyMap<string, string>,
  clusterArn: ReadonlyMap<string, string>,
  autoUpdate: ReadonlyMap<string, boolean>,
): CacheSecurityUpdate | null {
  const id = a.ReplicationGroupId ?? a.CacheClusterId;
  const resource =
    a.ReplicationGroupId !== undefined
      ? (groupArn.get(a.ReplicationGroupId) ?? a.ReplicationGroupId)
      : a.CacheClusterId !== undefined
        ? (clusterArn.get(a.CacheClusterId) ?? a.CacheClusterId)
        : id;
  const name = updateNameOrNull(a.ServiceUpdateName);
  return cacheSecurityUpdate({
    service: "elasticache",
    resource,
    update_name: name,
    type: a.ServiceUpdateType,
    severity: a.ServiceUpdateSeverity,
    recommended_apply_by: a.ServiceUpdateRecommendedApplyByDate,
    auto_update_after_apply_by: name === null ? undefined : autoUpdate.get(name),
    action_status: a.UpdateActionStatus,
  });
}

// MemoryDB reports updates per cluster: `available` is not yet applied, `scheduled` is waiting to start.
function memoryDbRecord(
  u: MemoryDbUpdatesPage["ServiceUpdates"] extends (infer E)[] | undefined ? E : never,
  arnByName: ReadonlyMap<string, string>,
): CacheSecurityUpdate | null {
  const status = u.Status === "available" ? "not-applied" : u.Status === "scheduled" ? "scheduled" : undefined;
  return cacheSecurityUpdate({
    service: "memorydb",
    resource: u.ClusterName === undefined ? undefined : (arnByName.get(u.ClusterName) ?? u.ClusterName),
    update_name: u.ServiceUpdateName,
    type: u.Type,
    auto_update_start: u.AutoUpdateStartDate,
    action_status: status,
  });
}

function domainProjection(d: NonNullable<DomainsOut["DomainStatusList"]>[number]) {
  const arn = arnOrNull(d.ARN, "es");
  if (arn === null) return null;
  const so = d.ServiceSoftwareOptions;
  return {
    ARN: arn,
    EngineVersion: searchEngine(d.EngineVersion)?.version ?? null,
    ServiceSoftware: {
      CurrentVersion: awsVersionOrNull(so?.CurrentVersion),
      NewVersion: awsVersionOrNull(so?.NewVersion),
      UpdateAvailable: so?.UpdateAvailable === true,
      UpdateStatus: closed(
        ["PENDING_UPDATE", "IN_PROGRESS", "COMPLETED", "NOT_ELIGIBLE", "ELIGIBLE", "ABORTED"],
        so?.UpdateStatus,
      ),
      AutomatedUpdateDate: isoOf(so?.AutomatedUpdateDate),
    },
  };
}

export type { CacheSecurityUpdate, SearchSoftwareUpdate };
