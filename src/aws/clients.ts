import { AccessAnalyzerClient } from "@aws-sdk/client-accessanalyzer";
import { AccountClient } from "@aws-sdk/client-account";
import { AthenaClient } from "@aws-sdk/client-athena";
import { CloudTrailClient } from "@aws-sdk/client-cloudtrail";
import { CloudWatchClient } from "@aws-sdk/client-cloudwatch";
import { CloudWatchLogsClient } from "@aws-sdk/client-cloudwatch-logs";
import { EC2Client } from "@aws-sdk/client-ec2";
import { ECRClient } from "@aws-sdk/client-ecr";
import { ECSClient } from "@aws-sdk/client-ecs";
import { EKSClient } from "@aws-sdk/client-eks";
import { ElasticBeanstalkClient } from "@aws-sdk/client-elastic-beanstalk";
import { ElastiCacheClient } from "@aws-sdk/client-elasticache";
import { EventBridgeClient } from "@aws-sdk/client-eventbridge";
import { GuardDutyClient } from "@aws-sdk/client-guardduty";
import { IAMClient } from "@aws-sdk/client-iam";
import { Inspector2Client } from "@aws-sdk/client-inspector2";
import { KafkaClient } from "@aws-sdk/client-kafka";
import { KMSClient } from "@aws-sdk/client-kms";
import { LambdaClient } from "@aws-sdk/client-lambda";
import { MemoryDBClient } from "@aws-sdk/client-memorydb";
import { MqClient } from "@aws-sdk/client-mq";
import { OpenSearchClient } from "@aws-sdk/client-opensearch";
import { OrganizationsClient } from "@aws-sdk/client-organizations";
import { RDSClient } from "@aws-sdk/client-rds";
import { S3Client } from "@aws-sdk/client-s3";
import { S3ControlClient } from "@aws-sdk/client-s3-control";
import { SecretsManagerClient } from "@aws-sdk/client-secrets-manager";
import { SNSClient } from "@aws-sdk/client-sns";
import { SSMClient } from "@aws-sdk/client-ssm";
import { STSClient } from "@aws-sdk/client-sts";
import { watchAwsTime } from "../collectors/aws/clock.js";
import { type AccountId, GLOBAL_REGION, type Region, type RunId, type Token } from "../model/primitives.js";
import type { ReceiptReason } from "../model/receipt.js";
import { createRequestHandler, type ProxyEnv, type RoutingHttpHandler } from "../net/http.js";
import type { ObsLog } from "../obs/log.js";
import type { AwsTimeSink } from "../time/trusted.js";
import { VERSION } from "../version.js";
import { type LiteBinding, liteBinding, liteTransport } from "./lite.js";
import { BudgetExhaustedError, type RateLimits } from "./ratelimit.js";
import { s3ClientOf } from "./s3-client.js";

// One client per (service, account, region) for the run, sharing the routing request handler and the step-3 retry
// policy.

export const SERVICE_CLIENTS = {
  accessanalyzer: AccessAnalyzerClient,
  account: AccountClient,
  athena: AthenaClient,
  cloudtrail: CloudTrailClient,
  cloudwatch: CloudWatchClient,
  logs: CloudWatchLogsClient,
  ec2: EC2Client,
  eks: EKSClient,
  events: EventBridgeClient,
  guardduty: GuardDutyClient,
  iam: IAMClient,
  kms: KMSClient,
  organizations: OrganizationsClient,
  rds: RDSClient,
  s3: S3Client,
  s3control: S3ControlClient,
  secretsmanager: SecretsManagerClient,
  sns: SNSClient,
  sts: STSClient,
  // The vulnerability collectors' clients (2.5; to): every one rides the scanner proxy in every region it reads, the
  // home region included.
  inspector2: Inspector2Client,
  ecr: ECRClient,
  ecs: ECSClient,
  ssm: SSMClient,
  lambda: LambdaClient,
  elasticache: ElastiCacheClient,
  memorydb: MemoryDBClient,
  opensearch: OpenSearchClient,
  kafka: KafkaClient,
  mq: MqClient,
  elasticbeanstalk: ElasticBeanstalkClient,
} as const;
export type ServiceName = keyof typeof SERVICE_CLIENTS;
export type ServiceClient<S extends ServiceName> = InstanceType<(typeof SERVICE_CLIENTS)[S]>;
export const SERVICE_NAMES = Object.keys(SERVICE_CLIENTS) as ServiceName[];

export const GLOBAL_SERVICES: ReadonlySet<ServiceName> = new Set<ServiceName>(["iam", "organizations", "account"]);

// How a client's home-region host is reached: an interface endpoint (the host in NO_PROXY), the S3 gateway, the scanner
// proxy's global set, or the proxy's home-region line — a host with no endpoint route, carried per account where
// network.proxied_home_hosts (config.yaml) names it; the run binds such a client only then (s3ControlRouted).
export type ClientRoute =
  | { via: "endpoint"; service: string }
  | { via: "s3-gateway" }
  | { via: "global" }
  | { via: "proxied-home"; service: string }
  // A regional host reached through the egress proxy only where the estate names the region (the flow-log sensor's
  // Athena host, one `athena.<r>` allowlist line per <FLOWLOG_REGION>); never at home, never an endpoint.
  | { via: "proxied-region"; service: string }
  // A regional host reached through the egress proxy in every region the scanner reads, the home region included: the
  // vulnerability collectors' services, which have no interface endpoint by default.
  | { via: "proxied-scanner"; host: string };

export const CLIENT_ROUTES: Readonly<Record<ServiceName, ClientRoute>> = {
  accessanalyzer: { via: "endpoint", service: "access-analyzer" },
  account: { via: "global" },
  athena: { via: "proxied-region", service: "athena" },
  cloudtrail: { via: "endpoint", service: "cloudtrail" },
  cloudwatch: { via: "endpoint", service: "monitoring" },
  logs: { via: "endpoint", service: "logs" },
  ec2: { via: "endpoint", service: "ec2" },
  eks: { via: "endpoint", service: "eks" },
  events: { via: "endpoint", service: "events" },
  guardduty: { via: "endpoint", service: "guardduty" },
  iam: { via: "global" },
  kms: { via: "endpoint", service: "kms" },
  organizations: { via: "global" },
  rds: { via: "endpoint", service: "rds" },
  s3: { via: "s3-gateway" },
  s3control: { via: "proxied-home", service: "s3-control" },
  secretsmanager: { via: "endpoint", service: "secretsmanager" },
  sns: { via: "endpoint", service: "sns" },
  sts: { via: "endpoint", service: "sts" },
  inspector2: { via: "proxied-scanner", host: "inspector2" },
  ecr: { via: "proxied-scanner", host: "api.ecr" },
  ecs: { via: "proxied-scanner", host: "ecs" },
  ssm: { via: "proxied-scanner", host: "ssm" },
  lambda: { via: "proxied-scanner", host: "lambda" },
  elasticache: { via: "proxied-scanner", host: "elasticache" },
  memorydb: { via: "proxied-scanner", host: "memory-db" },
  opensearch: { via: "proxied-scanner", host: "es" },
  kafka: { via: "proxied-scanner", host: "kafka" },
  mq: { via: "proxied-scanner", host: "mq" },
  elasticbeanstalk: { via: "proxied-scanner", host: "elasticbeanstalk" },
};

// The services the run reads through awslite (aws/lite.ts), with no SDK client in the run's factory: IAM Identity
// Center administration (host sso.<r>, signed `sso`), IAM Roles Anywhere, AWS Config, SQS, AWS Backup, CodeBuild,
// Cognito, CloudHSM, Elastic Load Balancing, API Gateway and Certificate Manager.
export const LITE_CLIENT_ROUTES = {
  sso: { via: "proxied-scanner", host: "sso" },
  rolesanywhere: { via: "proxied-scanner", host: "rolesanywhere" },
  // AWS Config (the recorder reads), SQS (queue listing and policies) and AWS Backup (vault policies).
  config: { via: "proxied-scanner", host: "config" },
  sqs: { via: "proxied-scanner", host: "sqs" },
  backup: { via: "proxied-scanner", host: "backup" },
  // CodeBuild (the cicd-identity collector's projects and stored source credentials).
  codebuild: { via: "proxied-scanner", host: "codebuild" },
  // Cognito user pools (the cognito collector's pool and client settings) and CloudHSM (the cloudhsm collector's
  // clusters).
  "cognito-idp": { via: "proxied-scanner", host: "cognito-idp" },
  cloudhsmv2: { via: "proxied-scanner", host: "cloudhsmv2" },
  // Load balancers with their listeners and targets (the elb collector) and REST and HTTP API stages (the apigateway
  // collector).
  elasticloadbalancing: { via: "proxied-scanner", host: "elasticloadbalancing" },
  apigateway: { via: "proxied-scanner", host: "apigateway" },
  // CloudFormation, for one read: whether each account-region's member stack holds the recon rule (run/lane-checks.ts
  // awsliteRecon), which every change check asks.
  tagging: { via: "proxied-scanner", host: "tagging" },
  cloudformation: { via: "proxied-scanner", host: "cloudformation" },
  // Certificate Manager (the elb collector's certificate descriptions for the readiness report).
  acm: { via: "proxied-scanner", host: "acm" },
} as const satisfies Readonly<Record<string, ClientRoute>>;
export type LiteServiceName = keyof typeof LITE_CLIENT_ROUTES;

// The proxy hosts of the scanner-proxied clients, in CLIENT_ROUTES order then LITE_CLIENT_ROUTES order: one allowlist
// line per region the scanner reads.
export const SCANNER_PROXIED_HOSTS: readonly string[] = [
  ...Object.values(CLIENT_ROUTES),
  ...Object.values(LITE_CLIENT_ROUTES),
].flatMap((r) => (r.via === "proxied-scanner" ? [r.host] : []));

// One awslite request's whole exchange, the proxy CONNECT included.
export const LITE_DEADLINE_MS = 30_000;

// The exact host the SDK dials for one account (S3 Control hoists AccountId into the host); the proxy matches exactly.
export function proxiedHomeHost(service: string, region: Region, account: string): string {
  return `${account}.${service}.${region}.amazonaws.com`;
}

export function s3ControlRouted(proxiedHomeHosts: readonly string[], homeRegion: Region, account: string): boolean {
  const route = CLIENT_ROUTES.s3control;
  return route.via === "proxied-home" && proxiedHomeHosts.includes(proxiedHomeHost(route.service, homeRegion, account));
}

export const RETRY = { mode: "adaptive", maxAttempts: 5 } as const;

export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  expiration?: Date;
  accountId?: string;
}
export type CredentialProvider = () => Promise<AwsCredentials>;

export interface ClientScope {
  // Absent only for the hub's own STS client before GetCallerIdentity has named the account.
  account?: AccountId;
  region: Region;
  // Absent = the SDK default provider chain (Pod Identity via the node agent for the hub).
  credentials?: CredentialProvider;
}

export interface CallCounter {
  calls: number;
  attempts: number;
}

export interface ClientFactoryOptions {
  runId: RunId;
  env?: ProxyEnv;
  requestHandler?: RoutingHttpHandler;
  limits?: RateLimits;
  log?: ObsLog;
  version?: string;
  // the run's trusted clock.
  timeSink?: AwsTimeSink;
  ignoreConfiguredEndpointUrls?: boolean;
}

interface CommonClientConfig {
  region: string;
  credentials?: CredentialProvider;
  ignoreConfiguredEndpointUrls?: boolean;
  retryMode: string;
  maxAttempts: number;
  requestHandler?: RoutingHttpHandler;
  customUserAgent: [string, string][];
}

const FACTORIES: { [S in ServiceName]: (c: CommonClientConfig) => ServiceClient<S> } = {
  accessanalyzer: (c) => new AccessAnalyzerClient(c),
  account: (c) => new AccountClient(c),
  athena: (c) => new AthenaClient(c),
  cloudtrail: (c) => new CloudTrailClient(c),
  cloudwatch: (c) => new CloudWatchClient(c),
  logs: (c) => new CloudWatchLogsClient(c),
  ec2: (c) => new EC2Client(c),
  eks: (c) => new EKSClient(c),
  events: (c) => new EventBridgeClient(c),
  guardduty: (c) => new GuardDutyClient(c),
  iam: (c) => new IAMClient(c),
  kms: (c) => new KMSClient(c),
  organizations: (c) => new OrganizationsClient(c),
  rds: (c) => new RDSClient(c),
  // Path-style, no redirect following (s3 row): a bucket call reaches s3.<region> of the region it was sent to and
  // fails there on a wrong-region host instead of following S3 to a host with no route.
  s3: (c) => s3ClientOf(c),
  // Account-level reads only (s3 row): the SDK hoists AccountId into the host, <account>.s3-control.<region>.
  s3control: (c) => new S3ControlClient(c),
  secretsmanager: (c) => new SecretsManagerClient(c),
  sns: (c) => new SNSClient(c),
  sts: (c) => new STSClient(c),
  inspector2: (c) => new Inspector2Client(c),
  ecr: (c) => new ECRClient(c),
  ecs: (c) => new ECSClient(c),
  ssm: (c) => new SSMClient(c),
  lambda: (c) => new LambdaClient(c),
  elasticache: (c) => new ElastiCacheClient(c),
  memorydb: (c) => new MemoryDBClient(c),
  opensearch: (c) => new OpenSearchClient(c),
  kafka: (c) => new KafkaClient(c),
  mq: (c) => new MqClient(c),
  elasticbeanstalk: (c) => new ElasticBeanstalkClient(c),
};

type Handler<A, R> = (args: A) => Promise<R>;
type Middleware = <A, R>(next: Handler<A, R>, context?: { commandName?: string }) => Handler<A, R>;

interface Pluggable {
  middlewareStack: {
    add(middleware: Middleware, options: { step: "initialize"; priority: "high"; name: string }): void;
    addRelativeTo(middleware: Middleware, options: { relation: "after"; toMiddleware: string; name: string }): void;
  };
}

function hasHeaders(request: unknown): request is { headers: Record<string, string> } {
  return typeof request === "object" && request !== null && "headers" in request && "hostname" in request;
}

// "wardensec/<ver> run/<run_id>" first, so the CloudTrail userAgent matches `^wardensec/`; the SDK's own UA follows.
export function userAgentPrefixMiddleware(prefix: string): Middleware {
  return (next) => (args) => {
    const request = (args as { request?: unknown }).request;
    if (hasHeaders(request)) {
      const existing = request.headers["user-agent"];
      request.headers["user-agent"] = existing === undefined || existing === "" ? prefix : `${prefix} ${existing}`;
    }
    return next(args);
  };
}

// The calls that end a query AWS is still billing: a spent budget counts them and never holds them back.
const ENDS_BILLED_QUERY: ReadonlySet<string> = new Set(["StopQueryCommand", "StopQueryExecutionCommand"]);

// Counts logical calls and spends the account budget before the SDK's retry loop; a throttled retry costs nothing.
export function callBudgetMiddleware(counter: CallCounter, account: string, take: () => boolean): Middleware {
  return (next, context) => (args) => {
    if (!take() && !ENDS_BILLED_QUERY.has(context?.commandName ?? ""))
      return Promise.reject(new BudgetExhaustedError(account, counter.calls));
    counter.calls += 1;
    return next(args);
  };
}

export function attemptCounterMiddleware(counter: CallCounter): Middleware {
  return (next) => (args) => {
    counter.attempts += 1;
    return next(args);
  };
}

export function runUserAgent(runId: RunId, version = VERSION): string {
  return `wardensec/${version} run/${runId}`;
}

const HUB_BOOTSTRAP = "hub";

// The SDK writes onto the credential object a client resolves (its `$source` attribution tag): each client gets its
// own plain copy of what the scope's provider answers, so a frozen or shared credential never reaches it.
const ownCopies =
  (provider: CredentialProvider): CredentialProvider =>
  async () => ({ ...(await provider()) });

export class ClientFactory {
  readonly userAgent: string;
  readonly requestHandler: RoutingHttpHandler;
  private readonly cache = new Map<string, unknown>();
  private readonly counters = new Map<string, CallCounter>();
  private readonly limits: RateLimits | undefined;
  private readonly runId: RunId;
  private readonly version: string;
  private readonly timeSink: AwsTimeSink | undefined;
  private readonly ignoreConfiguredEndpointUrls: boolean | undefined;

  constructor(options: ClientFactoryOptions) {
    this.runId = options.runId;
    this.version = options.version ?? VERSION;
    this.userAgent = runUserAgent(options.runId, this.version);
    this.requestHandler = options.requestHandler ?? createRequestHandler(options.env ?? process.env);
    this.limits = options.limits;
    this.timeSink = options.timeSink;
    this.ignoreConfiguredEndpointUrls = options.ignoreConfiguredEndpointUrls;
  }

  // The effective region for a service: global services pin to <GLOBAL_REGION> whatever the scope says.
  static regionFor(service: ServiceName, region: Region): Region {
    return GLOBAL_SERVICES.has(service) ? GLOBAL_REGION : region;
  }

  client<S extends ServiceName>(service: S, scope: ClientScope, options?: { singleAttempt: true }): ServiceClient<S> {
    const region = ClientFactory.regionFor(service, scope.region);
    const accountKey = scope.account ?? HUB_BOOTSTRAP;
    const key = `${service}|${accountKey}|${region}${options?.singleAttempt ? "|once" : ""}`;
    const cached = this.cache.get(key);
    if (cached !== undefined) return cached as ServiceClient<S>;

    const client = FACTORIES[service]({
      region,
      credentials: scope.credentials === undefined ? undefined : ownCopies(scope.credentials),
      ignoreConfiguredEndpointUrls: this.ignoreConfiguredEndpointUrls,
      retryMode: RETRY.mode,
      maxAttempts: options?.singleAttempt ? 1 : RETRY.maxAttempts,
      requestHandler: this.requestHandler,
      customUserAgent: [
        ["wardensec", this.version],
        ["run", this.runId],
      ],
    });
    this.plug(client, accountKey, scope.account);
    if (this.timeSink !== undefined)
      watchAwsTime(client, this.timeSink, service === "sts" ? "sts" : service === "s3" ? "s3" : "other");
    this.cache.set(key, client);
    return client;
  }

  // The awslite binding of one scope (aws/lite.ts): this factory's request handler, user agent, account budget,
  // counters and trusted-time sink, and the scope's credentials (the SDK's default chain when the scope names none,
  // resolved through this factory's own STS client so the chain is the SDK's, never a second copy).
  lite(scope: ClientScope): LiteBinding {
    const accountKey = scope.account ?? HUB_BOOTSTRAP;
    const key = `lite|${accountKey}|${scope.region}`;
    const cached = this.cache.get(key);
    if (cached !== undefined) return cached as LiteBinding;
    const counter = this.counterFor(accountKey);
    const budget =
      scope.account === undefined || this.limits === undefined ? undefined : this.limits.budget(scope.account);
    const transport = liteTransport(this.requestHandler, {
      userAgent: this.userAgent,
      spend: () => {
        if (!(budget?.take() ?? true)) throw new BudgetExhaustedError(accountKey, counter.calls);
        counter.calls += 1;
        counter.attempts += 1;
      },
      timeSink: this.timeSink,
    });
    const provider =
      scope.credentials ?? (() => this.client("sts", scope).config.credentials() as Promise<AwsCredentials>);
    const binding = liteBinding(transport, provider, LITE_DEADLINE_MS);
    // Not an SDK client: kept beside them for reuse, skipped by destroy().
    this.cache.set(key, binding);
    return binding;
  }

  counter(account: AccountId | typeof HUB_BOOTSTRAP): Readonly<CallCounter> {
    return { ...this.counterFor(account) };
  }

  allCounters(): ReadonlyMap<string, Readonly<CallCounter>> {
    return new Map([...this.counters].map(([a, c]) => [a, { ...c }]));
  }

  destroy(): void {
    for (const client of this.cache.values()) {
      const c = client as { destroy?: () => void };
      if (typeof c.destroy === "function") c.destroy();
    }
    this.cache.clear();
    this.requestHandler.destroy();
  }

  private counterFor(account: string): CallCounter {
    let c = this.counters.get(account);
    if (c === undefined) {
      c = { calls: 0, attempts: 0 };
      this.counters.set(account, c);
    }
    return c;
  }

  private plug(client: Pluggable, accountKey: string, account: AccountId | undefined): void {
    const counter = this.counterFor(accountKey);
    const budget = account === undefined || this.limits === undefined ? undefined : this.limits.budget(account);
    client.middlewareStack.add(
      callBudgetMiddleware(counter, accountKey, () => budget?.take() ?? true),
      {
        step: "initialize",
        priority: "high",
        name: "wardenCallBudget",
      },
    );
    client.middlewareStack.addRelativeTo(attemptCounterMiddleware(counter), {
      relation: "after",
      toMiddleware: "retryMiddleware",
      name: "wardenAttemptCounter",
    });
    client.middlewareStack.addRelativeTo(userAgentPrefixMiddleware(this.userAgent), {
      relation: "after",
      toMiddleware: "getUserAgentMiddleware",
      name: "wardenUserAgentPrefix",
    });
  }
}

export interface ClassifiedError {
  // Enum-like token for receipts' `errors[].code`; never the message.
  code: Token;
  reason: ReceiptReason | null;
  status: number | undefined;
  fault: "client" | "server" | "network" | "budget" | "unknown";
}

const THROTTLE_CODES = new Set([
  "Throttling",
  "ThrottlingException",
  "ThrottledException",
  "TooManyRequestsException",
  "RequestLimitExceeded",
  "RequestThrottled",
  "RequestThrottledException",
  "SlowDown",
  "EC2ThrottledException",
  "ProvisionedThroughputExceededException",
  "TransactionInProgressException",
  "BandwidthLimitExceeded",
]);
const DENIED_CODES = new Set([
  "AccessDenied",
  "AccessDeniedException",
  "UnauthorizedAccess",
  "UnauthorizedOperation",
  "AuthorizationError",
  "AuthorizationErrorException",
  "NotAuthorized",
  "AccessDeniedForDependencyException",
  "OptInRequired",
  "UnrecognizedClientException",
  "InvalidClientTokenId",
  "ExpiredToken",
  "ExpiredTokenException",
]);
const NETWORK_CODES = new Set([
  "TimeoutError",
  "RequestTimeout",
  "RequestTimeoutException",
  "ETIMEDOUT",
  "ECONNRESET",
  "ECONNREFUSED",
  "ENOTFOUND",
  "EAI_AGAIN",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "EPIPE",
  "AbortError",
  "AbortedError",
  "NetworkingError",
]);

export function tokenOf(raw: string | undefined, fallback = "UnknownError"): Token {
  const cleaned = (raw ?? "").replace(/[^A-Za-z0-9_.:/*+=-]/g, "_").slice(0, 128);
  return cleaned === "" ? fallback : cleaned;
}

interface ErrorShape {
  name?: unknown;
  code?: unknown;
  Code?: unknown;
  $fault?: unknown;
  $metadata?: { httpStatusCode?: unknown };
  $retryable?: { throttling?: unknown };
}

// Maps any SDK, transport or budget error to a receipt reason (CollectorReceipt.reason).
export function classifyError(e: unknown): ClassifiedError {
  if (e instanceof BudgetExhaustedError) {
    return { code: "BudgetExhausted", reason: "BudgetExhausted", status: undefined, fault: "budget" };
  }
  const shape: ErrorShape = typeof e === "object" && e !== null ? (e as ErrorShape) : {};
  const rawCode = [shape.Code, shape.code, shape.name].find((v): v is string => typeof v === "string" && v !== "");
  const code = tokenOf(rawCode, e instanceof Error ? tokenOf(e.name) : "UnknownError");
  const status = typeof shape.$metadata?.httpStatusCode === "number" ? shape.$metadata.httpStatusCode : undefined;
  const bare = code.replace(/^.*:/, "");
  // The egress proxy refused or never completed the tunnel: the call never reached AWS. It is a network fault like
  // ECONNREFUSED, never AccessDenied — reading our own allowlist's refusal as the estate's would send the operator to
  // IAM for a proxy problem.
  if (bare === "ProxyDenied" || bare === "TunnelFailed") {
    return { code, reason: "Timeout", status: undefined, fault: "network" };
  }
  if (THROTTLE_CODES.has(bare) || status === 429 || shape.$retryable?.throttling === true) {
    return { code, reason: "Throttled", status, fault: "client" };
  }
  if (DENIED_CODES.has(bare) || status === 403 || status === 401) {
    return { code, reason: "AccessDenied", status, fault: "client" };
  }
  if (NETWORK_CODES.has(bare) || shape.name === "TimeoutError") {
    return { code, reason: "Timeout", status, fault: "network" };
  }
  if (shape.$fault === "server" || (status !== undefined && status >= 500)) {
    return { code, reason: "Timeout", status, fault: "server" };
  }
  if (shape.$fault === "client" || (status !== undefined && status >= 400)) {
    return { code, reason: "AccessDenied", status, fault: "client" };
  }
  return { code, reason: null, status, fault: "unknown" };
}

export function isCredentialsMissing(e: unknown): boolean {
  const name = typeof e === "object" && e !== null ? (e as { name?: unknown }).name : undefined;
  return name === "CredentialsProviderError";
}
