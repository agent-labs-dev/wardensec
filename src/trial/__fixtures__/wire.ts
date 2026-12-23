import { createServer as createHttpsServer, type Server as HttpsServer } from "node:https";
import { connect, createServer, type Server, type Socket } from "node:net";
import { join } from "node:path";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { productionArtifacts, productionAuthorities, productionManifest } from "../artifacts.js";
import { Broker, type BrokerClock, type MfaPort } from "../broker.js";
import type { Command, Manifest, ReleaseBinding } from "../contract.js";
import { DRAIN_MS, serveWorker, WorkerConnection } from "../ipc.js";
import { emitManifest } from "../manifest-schema.js";
import { frozenOperations } from "../operations.js";
import { openRelayChannel, type RelayEvent, type RelayPorts, type ResolvedAddress, serveRelay } from "../relay.js";
import { TrialTranscript } from "../transcript.js";

export const ACCOUNT = "000000000001";
export const KEY_ID = "AKIAFIXTUREKEY000001";
export const SECRET = "fixture-secret-marker-0123456789";
export const SESSION_SECRET = "fixture-session-secret-marker-01";
export const SESSION_TOKEN = "fixture-session-token-marker-0123456789";
export const USER_ARN = `arn:aws:iam::${ACCOUNT}:user/fixture`;

export const NAMES = [
  "sts.us-east-1.amazonaws.com",
  "sts.us-west-2.amazonaws.com",
  "elasticloadbalancing.us-east-1.amazonaws.com",
  "elasticloadbalancing.us-west-2.amazonaws.com",
  "cloudfront.amazonaws.com",
];

export interface Captured {
  readonly host: string;
  readonly method: string;
  readonly path: string;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly body: string;
}

export interface Answer {
  readonly status?: number;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string | Buffer;
}

// Action names come from the frozen table: no wire descriptor is spelled outside operations.ts.
const named = (id: string) => {
  const operation = frozenOperations.find((candidate) => candidate.id === id);
  if (operation?.wire.protocol !== "query") throw new Error(`no query operation ${id}`);
  return operation.wire.action;
};
export const ACTIONS = {
  identity: named("sts.identity"),
  session: named("sts.mfa"),
  balancers: named("pq.elbv2.load-balancers"),
  listeners: named("pq.elbv2.listeners"),
  tags: named("pq.elbv2.tag-keys"),
  policies: named("pq.elbv2.ssl-policies"),
  certificates: named("pq.elbv2.certificates"),
  classicPolicies: named("pq.classic.policies"),
};

const xml = (action: string, result: string, ns = "https://sts.amazonaws.com/doc/2011-06-15/") =>
  `<${action}Response xmlns="${ns}"><${action}Result>${result}</${action}Result>` +
  `<ResponseMetadata><RequestId>fixture-request</RequestId></ResponseMetadata></${action}Response>`;

export const lbArn = (region: string, name: string, account = ACCOUNT) =>
  `arn:aws:elasticloadbalancing:${region}:${account}:loadbalancer/app/${name}/0123456789abcdef`;
export const listenerArn = (region: string, name: string) =>
  `arn:aws:elasticloadbalancing:${region}:${ACCOUNT}:listener/app/${name}/0123456789abcdef/0123456789abcdef`;

const elbNs = "http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/";

export function identityAnswer(arn = USER_ARN, account = ACCOUNT, userId = "AIDAFIXTUREUSER0001"): Answer {
  return {
    body: xml(ACTIONS.identity, `<Arn>${arn}</Arn><UserId>${userId}</UserId><Account>${account}</Account>`),
  };
}

export function balancersAnswer(
  region: string,
  names: readonly string[],
  next: string | null = null,
  account = ACCOUNT,
): Answer {
  const members = names
    .map(
      (name) =>
        `<member><LoadBalancerArn>${lbArn(region, name, account)}</LoadBalancerArn><Type>application</Type></member>`,
    )
    .join("");
  return {
    body: xml(
      ACTIONS.balancers,
      `<LoadBalancers>${members}</LoadBalancers>${next === null ? "" : `<NextMarker>${next}</NextMarker>`}`,
      elbNs,
    ),
  };
}

export function listenersAnswer(region: string, name: string, owner = name): Answer {
  return {
    body: xml(
      ACTIONS.listeners,
      `<Listeners><member><ListenerArn>${listenerArn(region, owner)}</ListenerArn>` +
        `<LoadBalancerArn>${lbArn(region, name)}</LoadBalancerArn><Port>443</Port><Protocol>HTTPS</Protocol>` +
        "<SslPolicy>ELBSecurityPolicy-TLS13-1-2-2021-06</SslPolicy></member></Listeners>",
      elbNs,
    ),
  };
}

const cfNs = "http://cloudfront.amazonaws.com/doc/2020-05-31/";
export const DISTRIBUTION = "EDFDVBD6FIXTURE";
export const VPC_ORIGIN = "vo_FIXTURE0001";

// Which account each CloudFront resource in an answer names; the run's own by default.
export interface CloudFrontOwners {
  readonly list?: string;
  readonly detail?: string;
  readonly tenant?: string;
  readonly group?: string;
  readonly origin?: string;
  readonly backend?: string;
}

// CloudFront answers in the shapes the service returns, ARNs included: one distribution with one VPC origin backed by
// a load balancer, one tenant and one connection group. Null for a request that is not CloudFront's.
export function cloudFrontAnswer(request: Captured, owners: CloudFrontOwners = {}): Answer | null {
  if (!request.host.startsWith("cloudfront.")) return null;
  const arn = (account: string | undefined, resource: string) =>
    `arn:aws:cloudfront::${account ?? ACCOUNT}:${resource}`;
  const path = request.path.split("?")[0] ?? "";
  if (path === "/2020-05-31/distribution")
    return {
      body:
        `<DistributionList xmlns="${cfNs}"><Marker></Marker><MaxItems>100</MaxItems><IsTruncated>false</IsTruncated>` +
        `<Quantity>1</Quantity><Items><DistributionSummary><Id>${DISTRIBUTION}</Id>` +
        `<ARN>${arn(owners.list, `distribution/${DISTRIBUTION}`)}</ARN><Status>Deployed</Status>` +
        "</DistributionSummary></Items></DistributionList>",
    };
  if (path === `/2020-05-31/distribution/${DISTRIBUTION}`)
    return {
      body:
        `<Distribution xmlns="${cfNs}"><Id>${DISTRIBUTION}</Id><ARN>${arn(owners.detail, `distribution/${DISTRIBUTION}`)}</ARN>` +
        "<Status>Deployed</Status><DomainName>d1fixture.cloudfront.net</DomainName><DistributionConfig><Enabled>true</Enabled>" +
        "<Origins><Quantity>1</Quantity><Items><Origin><Id>app</Id><DomainName>app.example.test</DomainName>" +
        `<VpcOriginConfig><VpcOriginId>${VPC_ORIGIN}</VpcOriginId></VpcOriginConfig></Origin></Items></Origins>` +
        "<DefaultCacheBehavior><TargetOriginId>app</TargetOriginId><ViewerProtocolPolicy>redirect-to-https</ViewerProtocolPolicy>" +
        "</DefaultCacheBehavior></DistributionConfig></Distribution>",
    };
  if (path === `/2020-05-31/vpc-origin/${VPC_ORIGIN}`)
    return {
      body:
        `<VpcOrigin xmlns="${cfNs}"><Id>${VPC_ORIGIN}</Id><Arn>${arn(owners.origin, `vpcorigin/${VPC_ORIGIN}`)}</Arn>` +
        `<VpcOriginEndpointConfig><Name>app</Name><Arn>${lbArn("us-east-1", "web", owners.backend)}</Arn>` +
        "<OriginProtocolPolicy>https-only</OriginProtocolPolicy></VpcOriginEndpointConfig></VpcOrigin>",
    };
  if (path === "/2020-05-31/distribution-tenants")
    return {
      body:
        `<ListDistributionTenantsResult xmlns="${cfNs}"><DistributionTenantList><DistributionTenantSummary>` +
        `<Id>dt_fixture1</Id><Arn>${arn(owners.tenant, "distribution-tenant/dt_fixture1")}</Arn>` +
        `<DistributionId>${DISTRIBUTION}</DistributionId><Enabled>true</Enabled><Status>Deployed</Status>` +
        "</DistributionTenantSummary></DistributionTenantList></ListDistributionTenantsResult>",
    };
  if (path === "/2020-05-31/connection-groups")
    return {
      body:
        `<ListConnectionGroupsResult xmlns="${cfNs}"><ConnectionGroups><ConnectionGroupSummary><Id>cg_fixture1</Id>` +
        `<Arn>${arn(owners.group, "connection-group/cg_fixture1")}</Arn><RoutingEndpoint>cg.example.test</RoutingEndpoint>` +
        "<Enabled>true</Enabled><Status>Deployed</Status></ConnectionGroupSummary></ConnectionGroups></ListConnectionGroupsResult>",
    };
  return null;
}

export const denied: Answer = {
  status: 403,
  body: "<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>no</Message></Error></ErrorResponse>",
};
export const throttled: Answer = {
  status: 400,
  body: "<ErrorResponse><Error><Type>Sender</Type><Code>Throttling</Code><Message>slow</Message></Error></ErrorResponse>",
};

export function action(request: Captured): string | null {
  return new URLSearchParams(request.body).get("Action");
}

// The default AWS: identity for STS, one balancer with one listener per Region, empty everything else.
export function defaultAnswer(request: Captured): Answer {
  const region = /\.(us-[a-z]+-\d)\./.exec(request.host)?.[1] ?? "us-east-1";
  const name = action(request);
  if (request.host.startsWith("sts.")) {
    if (name === ACTIONS.session)
      return {
        body: xml(
          ACTIONS.session,
          `<Credentials><AccessKeyId>ASIAFIXTURESESSION01</AccessKeyId><SecretAccessKey>${SESSION_SECRET}</SecretAccessKey>` +
            `<SessionToken>${SESSION_TOKEN}</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials>`,
        ),
      };
    return identityAnswer();
  }
  if (request.host.startsWith("elasticloadbalancing.")) {
    const version = new URLSearchParams(request.body).get("Version");
    if (version === "2012-06-01")
      return {
        body: xml(
          name ?? ACTIONS.balancers,
          name === ACTIONS.balancers ? "<LoadBalancerDescriptions/>" : "<PolicyDescriptions/>",
          "http://elasticloadbalancing.amazonaws.com/doc/2012-06-01/",
        ),
      };
    if (name === ACTIONS.balancers) return balancersAnswer(region, ["web"]);
    if (name === ACTIONS.listeners) return listenersAnswer(region, "web");
    if (name === ACTIONS.tags) {
      const arn = new URLSearchParams(request.body).get("ResourceArns.member.1") ?? "";
      return {
        body: xml(
          ACTIONS.tags,
          `<TagDescriptions><member><ResourceArn>${arn}</ResourceArn><Tags><member><Key>team</Key></member></Tags></member></TagDescriptions>`,
          elbNs,
        ),
      };
    }
    if (name === ACTIONS.policies)
      return {
        body: xml(
          ACTIONS.policies,
          "<SslPolicies><member><Name>ELBSecurityPolicy-TLS13-1-2-2021-06</Name>" +
            "<SslProtocols><member>TLSv1.3</member></SslProtocols></member></SslPolicies>",
          elbNs,
        ),
      };
    return { body: xml(name ?? ACTIONS.certificates, "<Certificates/>", elbNs) };
  }
  if (request.path.startsWith("/2020-05-31/distribution?") || request.path === "/2020-05-31/distribution")
    return {
      body: '<DistributionList xmlns="http://cloudfront.amazonaws.com/doc/2020-05-31/"><Items/><IsTruncated>false</IsTruncated><Quantity>0</Quantity></DistributionList>',
    };
  if (request.path.includes("distribution-tenants"))
    return { body: "<ListDistributionTenantsResult><DistributionTenantList/></ListDistributionTenantsResult>" };
  return { body: "<ListConnectionGroupsResult><ConnectionGroups/></ListConnectionGroupsResult>" };
}

// Time moves only when the broker sleeps. A test may hold the next sleep (`gate`) to let another caller run first; a
// held sleep ends when the gate opens with no time passed, as a sleeper woken early would. With `holdTimeouts`, a
// cancellable sleep (a pause racing a person's answer) ends only when it is cancelled.
export class FakeClock implements BrokerClock {
  at = 1_000_000;
  readonly sleeps: number[] = [];
  gate: Promise<void> | null = null;
  gated = 0;
  holdTimeouts = false;
  now = () => new Date("2026-01-01T00:00:00.000Z");
  monotonic = () => this.at;
  sleep = (ms: number, signal?: AbortSignal): Promise<void> => {
    this.sleeps.push(ms);
    if (signal && this.holdTimeouts)
      return new Promise((resolve) => signal.addEventListener("abort", () => resolve(), { once: true }));
    const gate = this.gate;
    this.gate = null;
    if (gate) {
      this.gated++;
      return gate;
    }
    if (!signal?.aborted) this.at += ms;
    return Promise.resolve();
  };
}

export interface HarnessOptions {
  readonly command?: Command;
  readonly manifest?: Manifest;
  readonly regions?: readonly string[];
  readonly run?: string;
  readonly mfa?: MfaPort | null;
}

export interface Certificate {
  readonly key: string;
  readonly cert: string;
}

export function variant(manifest: Manifest, change: (operation: Manifest["operations"][number]) => object): Manifest {
  return { ...manifest, operations: manifest.operations.map((operation) => ({ ...operation, ...change(operation) })) };
}

export function releaseFor(manifest: Manifest): ReleaseBinding {
  return {
    release: "fixture",
    manifestSha256: emitManifest(manifest).sha256,
    authoritySha256: productionArtifacts().authorities.sha256,
  };
}

// The whole local chain over real sockets: worker -> Unix socket -> broker -> Unix socket -> relay -> TCP -> a TLS
// server that answers as AWS. Only the relay's resolver, dial target and address rule, and the broker's roots, are
// the fixture's.
export class Harness {
  readonly brokerTranscript = new TrialTranscript("fixture");
  readonly workerTranscript = new TrialTranscript("fixture");
  readonly requests: Captured[] = [];
  readonly relayEvents: RelayEvent[] = [];
  readonly relayBytes: Buffer[] = [];
  readonly workerFrames: Buffer[] = [];
  readonly clock = new FakeClock();
  respond: (request: Captured) => Answer = defaultAnswer;
  resolve: (name: string) => readonly ResolvedAddress[] = () => [{ address: "127.0.0.1", family: 4 }];
  admit: (address: string) => boolean = (address) => address === "127.0.0.1";
  // A dial the test holds open until its signal fires; each abandoned dial is counted.
  stall = false;
  abandoned = 0;
  dials = 0;
  channels = 0;
  readonly dialTimes: number[] = [];
  hold: Promise<void> | null = null;
  active = 0;
  maxActive = 0;
  broker!: Broker;
  worker!: WorkerConnection;
  private aws!: HttpsServer;
  private relay!: Server;
  private readonly servers: Server[] = [];
  private readonly sockets: Socket[] = [];
  private readonly dir = makeTempDir("wd-trial-");
  readonly manifest: Manifest;
  readonly release: ReleaseBinding;
  readonly regions: readonly string[];
  readonly command: Command;

  constructor(
    private readonly certificate: Certificate,
    private readonly options: HarnessOptions = {},
  ) {
    this.manifest = options.manifest ?? productionManifest;
    this.release = releaseFor(this.manifest);
    this.regions = options.regions ?? ["us-east-1"];
    this.command = options.command ?? "post-quantum";
  }

  get relayPath(): string {
    return join(this.dir, "r.sock");
  }

  async listen(): Promise<void> {
    const { key, cert } = this.certificate;
    this.aws = createHttpsServer({ key, cert }, (request, response) => {
      const chunks: Buffer[] = [];
      request.on("data", (chunk: Buffer) => chunks.push(chunk));
      request.on("end", async () => {
        this.active++;
        this.maxActive = Math.max(this.maxActive, this.active);
        if (this.hold) await this.hold;
        this.active--;
        const captured: Captured = {
          host: String(request.headers.host),
          method: request.method ?? "",
          path: request.url ?? "",
          headers: request.headers,
          body: Buffer.concat(chunks).toString("utf8"),
        };
        this.requests.push(captured);
        const answer = this.respond(captured);
        response.writeHead(answer.status ?? 200, { "content-type": "text/xml", ...answer.headers });
        response.end(answer.body ?? "");
      });
    });
    await new Promise<void>((resolve) => this.aws.listen(0, "127.0.0.1", resolve));
    const address = this.aws.address();
    const port = typeof address === "object" && address ? address.port : 0;
    const ports: RelayPorts = {
      table: productionAuthorities,
      idleMs: 10_000,
      maxBytes: 8 * 1024 * 1024,
      resolve: (name) => Promise.resolve(this.resolve(name)),
      admit: (candidate) => this.admit(candidate),
      dial: (target, signal) =>
        new Promise((resolve, reject) => {
          this.dials++;
          this.dialTimes.push(this.clock.at);
          if (this.stall) {
            signal.addEventListener("abort", () => {
              this.abandoned++;
              reject(new Error("abandoned"));
            });
            return;
          }
          const socket = connect({ host: target.address, port });
          this.sockets.push(socket);
          const write = socket.write.bind(socket) as (...args: unknown[]) => boolean;
          socket.write = ((chunk: unknown, ...rest: unknown[]) => {
            if (Buffer.isBuffer(chunk)) this.relayBytes.push(Buffer.from(chunk));
            return write(chunk, ...rest);
          }) as typeof socket.write;
          socket.on("data", (chunk: Buffer) => this.relayBytes.push(Buffer.from(chunk)));
          socket.once("connect", () => resolve(socket));
          socket.once("error", reject);
        }),
    };
    this.relay = createServer((socket) => {
      this.sockets.push(socket);
      serveRelay(socket, ports, (event) => this.relayEvents.push(event));
    });
    await new Promise<void>((resolve) => this.relay.listen(this.relayPath, resolve));
    this.broker = new Broker({
      manifest: this.manifest,
      authorities: productionAuthorities,
      release: this.release,
      command: this.command,
      run: this.options.run ?? "run-fixture",
      regions: this.regions,
      trust: { roots: [cert] },
      clock: this.clock,
      channel: (request, signal) => {
        this.channels++;
        const socket = connect(this.relayPath);
        this.sockets.push(socket);
        return openRelayChannel(socket, request, signal);
      },
    });
    this.broker.load({ accessKeyId: KEY_ID, secretAccessKey: SECRET }, this.options.mfa ?? null);
  }

  // Binds the run as a pinned one, acknowledges and connects a worker.
  async start(): Promise<void> {
    await this.listen();
    await this.broker.bind(ACCOUNT, null);
    this.broker.acknowledge();
    await this.connectWorker();
  }

  // A broker socket with no worker library on it: the test writes the frames itself.
  async rawWorker(): Promise<Socket> {
    const path = join(this.dir, `w${this.sockets.length}.sock`);
    const server = createServer((socket) => {
      this.sockets.push(socket);
      socket.on("data", (chunk: Buffer) => this.workerFrames.push(Buffer.from(chunk)));
      void serveWorker(socket, this.broker, this.manifest.limits.frameBytes, DRAIN_MS, this.brokerTranscript);
    });
    this.servers.push(server);
    await new Promise<void>((resolve) => server.listen(path, resolve));
    const socket = connect(path);
    this.sockets.push(socket);
    socket.on("error", () => socket.destroy());
    socket.on("data", (chunk: Buffer) => this.workerFrames.push(Buffer.from(chunk)));
    await new Promise<void>((resolve) => socket.once("connect", () => resolve()));
    return socket;
  }

  async connectWorker(scope = { account: ACCOUNT, partition: "aws" as const, region: this.regions[0] ?? "" }) {
    const socket = await this.rawWorker();
    this.worker = new WorkerConnection(
      socket,
      { version: 1, command: this.command, release: this.release, scope },
      this.manifest.limits.frameBytes,
      this.workerTranscript,
    );
    return this.worker;
  }

  hello(change: object = {}) {
    return {
      v: 1,
      hello: {
        version: 1,
        command: this.command,
        release: this.release,
        scope: { account: ACCOUNT, partition: "aws", region: this.regions[0] },
        ...change,
      },
    };
  }

  // Everything the worker side received and everything the relay carried, as one string, for leak checks.
  exposure(): string {
    return [...this.workerFrames, ...this.relayBytes].map((chunk) => chunk.toString("latin1")).join("\n");
  }

  async close(): Promise<void> {
    this.broker?.close();
    for (const socket of this.sockets) socket.destroy();
    await Promise.all(
      [this.aws, this.relay, ...this.servers].map(
        (server) =>
          new Promise<void>((resolve) => {
            if (!server) return resolve();
            if ("closeAllConnections" in server) server.closeAllConnections();
            server.close(() => resolve());
          }),
      ),
    );
  }
}
