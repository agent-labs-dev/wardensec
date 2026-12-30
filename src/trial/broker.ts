import { createHash, randomBytes } from "node:crypto";
import { request as httpRequest, type IncomingMessage } from "node:http";
import type { Socket } from "node:net";
import { rootCertificates, type TLSSocket, connect as tlsConnect } from "node:tls";
import {
  AwsError,
  checkHttpRequest,
  type HttpRequest,
  type HttpResponse,
  headerObject,
  MAX_RESPONSE_HEADER_BYTES,
  readBounded,
  type Transport,
  TransportError,
} from "../awslite/http.js";
import { queryClient } from "../awslite/query.js";
import { req, str, struct, time } from "../awslite/shape.js";
import { amzDate, type Credentials, canonicalRequest } from "../awslite/sigv4.js";
import { stsClient } from "../awslite/svc/sts.js";
import { parseXmlBody, type XmlElement } from "../awslite/xml.js";
import { canonical } from "../policy/canonical.js";
import { Admission, type AdmissionRequest, authorityFor, type BrokerState, type HandleReference } from "./admission.js";
import {
  type AttemptAdmission,
  type AttemptOutcome,
  type AttemptRecord,
  type AuthorityTable,
  type Command,
  type Denial,
  type Handle,
  type LocalRefusal,
  type Manifest,
  type Operation,
  type Partition,
  type Receipt,
  type ReleaseBinding,
  type Reply,
  type Scope,
  type WireFailure,
  type WorkerBinding,
  wireFailures,
} from "./contract.js";
import { WorkerOverrun, type WorkerRequest } from "./ipc.js";
import { emitAuthorityTable, emitManifest } from "./manifest-schema.js";
import { validateProjection } from "./projections.js";
import { readInventory } from "./reader.js";
import { deriveReceipt, receiptKey } from "./receipts.js";
import type { RelayRequest } from "./relay.js";
import { classicPolicyNames, classifyResponse, constructRequest, validateHeaders } from "./wire.js";

type Authority = AuthorityTable["authorities"][number];
type Values = Readonly<Record<string, unknown>>;

// The trust roots the broker verifies AWS with: the runtime's bundled roots only. NODE_EXTRA_CA_CERTS, a user CA
// file and NODE_TLS_REJECT_UNAUTHORIZED reach none of them.
export interface BrokerTrust {
  readonly roots: readonly string[];
}
export function productionTrust(): BrokerTrust {
  return { roots: [...rootCertificates] };
}

export interface BrokerClock {
  now(): Date;
  monotonic(): number;
  // Resolves after ms, or at once when the signal fires; a sleep that lost a race leaves no timer behind.
  sleep(ms: number, signal?: AbortSignal): Promise<void>;
}

export function abortableSleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal?.aborted) {
      resolve();
      return;
    }
    const done = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal?.addEventListener("abort", done, { once: true });
  });
}

export const systemClock: BrokerClock = {
  now: () => new Date(),
  monotonic: () => performance.now(),
  sleep: abortableSleep,
};

// One meter per run, shared by every send the broker makes: discovery, identity, inventory, retries and MFA. A start
// is charged immediately before the relay is asked for a socket, so a send that fails before any header still counts.
// The start spacing is checked again at the moment a slot is claimed, not only before a wait.
export class Meter {
  private count = 0;
  private busy = false;
  private last = Number.NEGATIVE_INFINITY;
  private inventoryFrom: number | null = null;

  constructor(
    private readonly limits: Manifest["limits"],
    private readonly clock: BrokerClock,
  ) {}

  get started(): number {
    return this.count;
  }

  get remaining(): number {
    return this.limits.attemptStarts - this.count;
  }

  openInventory(): void {
    this.inventoryFrom ??= this.clock.monotonic();
  }

  // The MFA pause is timed on its own and charged to the run's elapsed time, not to the inventory window.
  excuse(ms: number): void {
    if (this.inventoryFrom !== null && ms > 0) this.inventoryFrom += ms;
  }

  // What is left of the inventory window, or null before it opens.
  windowLeft(): number | null {
    if (this.inventoryFrom === null) return null;
    return this.limits.inventoryMs - (this.clock.monotonic() - this.inventoryFrom);
  }

  available(inventory: boolean): boolean {
    if (this.busy || this.count >= this.limits.attemptStarts) return false;
    const left = inventory ? this.windowLeft() : null;
    return left === null || left > 0;
  }

  paced(): boolean {
    return this.clock.monotonic() - this.last >= 1000 / this.limits.startsPerSecond;
  }

  async pace(): Promise<void> {
    const wait = this.last + 1000 / this.limits.startsPerSecond - this.clock.monotonic();
    if (wait > 0) await this.clock.sleep(wait);
  }

  charge(): void {
    if (this.busy || this.count >= this.limits.attemptStarts || !this.paced()) throw new Error("METER_REFUSED");
    this.count++;
    this.busy = true;
    this.last = this.clock.monotonic();
  }

  release(): void {
    this.busy = false;
  }

  // The attempt's one deadline, from relay admission to the end of the response: the attempt time, cut to what is
  // left of the inventory window when the send is part of it.
  budget(inventory: boolean): number {
    const left = inventory ? this.windowLeft() : null;
    const ms = left === null ? this.limits.attemptMs : Math.min(this.limits.attemptMs, left);
    return Math.max(1, Math.floor(ms));
  }
}

export interface Identity {
  readonly account: string;
  readonly partition: Partition;
  readonly arn: string;
  readonly userId: string;
  readonly principal: string;
  readonly kind: "iam-user" | "assumed-role" | "federated-user" | "root";
}

const ARN = /^arn:(aws|aws-cn|aws-us-gov):(iam|sts)::(\d{12}):([\x21-\x7e]{1,1600})$/;

// The principal the ARN names, without its session detail where AWS rotates it: an assumed-role session keeps its
// role and session name, an IAM user keeps its path and name.
export function normalizeIdentity(input: { account: string; arn: string; userId: string }): Identity {
  const match = ARN.exec(input.arn);
  if (!match || match[3] !== input.account) throw new Error("IDENTITY_MALFORMED");
  const partition = match[1] as Partition;
  const service = match[2];
  const resource = match[4] ?? "";
  const kind =
    service === "iam" && resource === "root"
      ? "root"
      : service === "iam" && resource.startsWith("user/")
        ? "iam-user"
        : service === "sts" && /^assumed-role\/[^/]+\/[^/]+$/.test(resource)
          ? "assumed-role"
          : service === "sts" && resource.startsWith("federated-user/")
            ? "federated-user"
            : null;
  if (!kind) throw new Error("IDENTITY_MALFORMED");
  return { account: input.account, partition, arn: input.arn, userId: input.userId, principal: input.arn, kind };
}

export function partitionOf(region: string): Partition {
  return region.startsWith("cn-") ? "aws-cn" : region.startsWith("us-gov-") ? "aws-us-gov" : "aws";
}

// The prompt for one code. The signal fires when the broker stops waiting (the pause ran out or the run closed): a
// terminal prompt removes its input listener then, so a late answer reaches nobody.
export interface MfaPort {
  readonly serial: string;
  code(signal: AbortSignal): Promise<string | null>;
}

export interface BrokerPorts {
  readonly manifest: Manifest;
  readonly authorities: AuthorityTable;
  readonly release: ReleaseBinding;
  readonly command: Command;
  readonly run: string;
  // The run's explicit Regions. The first is the one the scope, STS and global reads are bound to.
  readonly regions: readonly string[];
  // One relay socket for one attempt. The signal is the attempt's deadline: when it fires the socket is destroyed.
  channel(request: RelayRequest, signal: AbortSignal): Promise<Socket>;
  readonly trust: BrokerTrust;
  readonly clock: BrokerClock;
}

interface Minted {
  readonly reference: HandleReference;
  readonly values: Values;
}

// A continuation the broker issued: its own page reference and marker, and the dependencies its chain was read with,
// bound to it so the chain can go on under a later generation. `tokens` are the worker's names for those dependencies.
interface PageEntry {
  readonly reference: HandleReference;
  readonly marker: string;
  readonly number: number;
  readonly handles: Readonly<Record<string, HandleReference>>;
  readonly values: Readonly<Record<string, Values>>;
  readonly tokens: Readonly<Record<string, readonly string[]>>;
  used: boolean;
}

// What one admitted attempt may use on the wire: the credentials it was admitted with, its one deadline, and the
// relay sockets it opened, which must be closed before its meter slot is given back.
interface Wire {
  readonly credentials: () => Credentials;
  readonly signal: AbortSignal;
  readonly deadlineMs: number;
  readonly channels: Socket[];
  // The bodies of the answers this attempt received, for checks that read what a decoder leaves out.
  readonly bodies: Buffer[];
}

const SESSION_TOKEN = struct({
  Credentials: req(
    struct({
      AccessKeyId: req(str({ pattern: /^[A-Z0-9]{16,128}$/ })),
      SecretAccessKey: req(str({ pattern: /^[\x21-\x7e]{16,256}$/ })),
      SessionToken: req(str({ pattern: /^[\x21-\x7e]{16,32768}$/, maxLength: 32768 })),
      Expiration: req(time()),
    }),
  ),
});

// A response whose HTTP framing is wrong (a parser error, an upgrade, too many header fields, a body cut short). It
// is a protocol failure, never a network one: AWS answered, and the answer was not one this reader accepts.
export class FramingError extends Error {
  override readonly name = "FramingError";
}

function failure(reason: string): WireFailure {
  return (wireFailures as readonly string[]).includes(reason) ? (reason as WireFailure) : "protocol";
}

class RejectedSignIn extends Error {}

export function outcomeOf(error: unknown): WireFailure {
  if (error instanceof RejectedSignIn) return "expired";
  if (error instanceof FramingError) return "protocol";
  if (error instanceof TransportError) {
    if (error.failure === "deadline") return "timeout";
    return error.failure === "too_large" ? "protocol" : "unavailable";
  }
  if (error instanceof AwsError) {
    if (error.kind === "throttled") return "throttled";
    if (error.kind === "denied") return "denied";
    return error.kind === "server" ? "unavailable" : "protocol";
  }
  if (error instanceof Error && error.name === "RelayRefused") return "unavailable";
  return "protocol";
}

const UNKNOWN = { producer: "", consumer: "", kind: "dependency" } as const;

// Local refusals a run keeps before it closes the worker that causes them.
export const LOCAL_REFUSALS = 2048;

export class BrokerHalted extends Error {
  override readonly name = "BrokerHalted";
}
/** The session is in another account than the run was bound to: the account AWS named in the identity read. */
export class OtherAccount extends BrokerHalted {
  constructor(readonly found: string) {
    super("EXPECTED_ACCOUNT_MISMATCH");
  }
}

type Row = Readonly<Record<string, unknown>>;
interface RowContext {
  readonly scope: Scope;
  readonly values: Readonly<Record<string, Values>>;
  readonly staged: ReadonlyMap<string, Minted>;
  readonly limits: Manifest["limits"];
}
// How the broker checks what a provider returned for one operation before any of it is projected or any handle in it
// is issued: `check` holds each row to the run's partition, account and Region and to the parent it was read for;
// `key` names the identity a paged chain must not repeat.
interface RowRule {
  readonly list: boolean;
  readonly key: ((row: Row, context: RowContext) => string | null) | null;
  readonly check: (row: Row, context: RowContext) => boolean;
  // Where the decoder keeps an identity out of the projection, the answer itself is read: every resource it names
  // must be the run's, in the order the projection carries them.
  readonly answer?: (root: XmlElement, projection: unknown, context: RowContext) => boolean;
}

const ARN_PARTS = /^arn:(aws|aws-cn|aws-us-gov):([a-z0-9-]{1,64}):([a-z0-9-]{0,32}):(\d{12}):([\x21-\x7e]{1,1600})$/;

// The resource part of an ARN in the run's partition and account, for one service, with the Region the run's scope
// names ("scope"), no Region ("none") or any Region ("any"); null for anything else.
export function arnResource(value: unknown, scope: Scope, service: string, region: "scope" | "none" | "any") {
  return resource(value, scope, service, region, scope.account);
}

// Only terminal references may belong to a different account. A value
// used for another read must pass arnResource with the bound account.
function resource(
  value: unknown,
  scope: Scope,
  service: string,
  region: "scope" | "none" | "any",
  owner: string | null,
) {
  if (typeof value !== "string") return null;
  const match = ARN_PARTS.exec(value);
  if (!match || match[1] !== scope.partition || match[2] !== service || (owner !== null && match[4] !== owner))
    return null;
  if (region === "scope" && match[3] !== scope.region) return null;
  if (region === "none" && match[3] !== "") return null;
  return match[5] ?? null;
}

// A certificate a listener or distribution names: an ACM certificate of the account (in the run's Region for a load
// balancer) or an IAM server certificate of the account.
function ownCertificate(value: unknown, scope: Scope, regional: boolean): boolean {
  if (value === null) return true;
  return (
    arnResource(value, scope, "acm", regional ? "scope" : "any")?.startsWith("certificate/") === true ||
    arnResource(value, scope, "iam", "none")?.startsWith("server-certificate/") === true
  );
}

const REGION = /^[a-z]{2}(?:-[a-z0-9]+)+-\d{1,2}$/;

const BACKEND_ELB = /^loadbalancer\/(?:app|net)\/[^/\s]+\/[^/\s]+$/;
const BACKEND_EC2 = /^instance\/i-[0-9a-f]{8,17}$/;

// A shared VPC origin can point at a regional backend in the owner's account.
// Neither this ARN nor the VPC origin ARN is used to issue a handle.
function originBackend(value: unknown, scope: Scope): boolean {
  if (typeof value !== "string") return false;
  const match = ARN_PARTS.exec(value);
  if (match === null || match[1] !== scope.partition || !REGION.test(match[3] ?? "")) return false;
  const resource = match[5] ?? "";
  return (
    (match[2] === "elasticloadbalancing" && BACKEND_ELB.test(resource)) ||
    (match[2] === "ec2" && BACKEND_EC2.test(resource))
  );
}

// The elements named `name` below `element`, at any depth.
function named(element: XmlElement, name: string, out: XmlElement[] = []): XmlElement[] {
  for (const child of element.children) {
    if (child.name === name) out.push(child);
    else named(child, name, out);
  }
  return out;
}

function childText(element: XmlElement, names: readonly string[]): string | null {
  const found = element.children.filter((child) => names.includes(child.name));
  return found.length === 1 ? (found[0]?.text ?? null) : null;
}

// Global ARN with the element's own Id, matching the requested Id when there was one.
// Only a VPC origin may be shared into this account.
function cloudFrontId(
  element: XmlElement,
  scope: Scope,
  kind: "distribution" | "distribution-tenant" | "connection-group" | "vpcorigin",
  wanted: string | null = null,
): string | null {
  const id = childText(element, ["Id"]);
  const arn = childText(element, ["ARN", "Arn"]);
  const owner = kind === "vpcorigin" ? null : scope.account;
  if (id === null || resource(arn, scope, "cloudfront", "none", owner) !== `${kind}/${id}`) return null;
  return wanted === null || wanted === id ? id : null;
}

// Every summary of a CloudFront listing is the run's, and the projection's rows are those summaries in order.
function ownListing(
  summary: string,
  kind: "distribution" | "distribution-tenant" | "connection-group",
  rowId: (row: Row, context: RowContext) => string | null,
) {
  return (root: XmlElement, projection: unknown, context: RowContext) => {
    const ids = named(root, summary).map((element) => cloudFrontId(element, context.scope, kind));
    const rows = Array.isArray(projection) ? (projection as Row[]) : [];
    return (
      ids.every((id) => id !== null) &&
      ids.length === rows.length &&
      rows.every((row, index) => rowId(row, context) === ids[index])
    );
  };
}

const text = (value: unknown): string | null => (typeof value === "string" ? value : null);
const slot = (context: RowContext, name: string, field: string) => text(context.values[name]?.[field]);
const ALWAYS = () => true;

export const rowRules: Readonly<Record<string, RowRule>> = {
  "pq.elbv2.load-balancers": {
    list: true,
    key: (row) => text(row.arn),
    check: (row, { scope }) =>
      arnResource(row.arn, scope, "elasticloadbalancing", "scope")?.startsWith("loadbalancer/") === true,
  },
  "pq.elbv2.listeners": {
    list: true,
    key: (row) => text(row.arn),
    check: (row, context) => {
      const parent = slot(context, "loadBalancer", "arn");
      const balancer = arnResource(parent, context.scope, "elasticloadbalancing", "scope");
      const listener = arnResource(row.arn, context.scope, "elasticloadbalancing", "scope");
      const tls = row.mutualAuthentication as Row | null;
      const store = tls?.trustStoreArn ?? null;
      return (
        balancer?.startsWith("loadbalancer/") === true &&
        row.loadBalancerArn === parent &&
        listener?.startsWith(`listener/${balancer.slice("loadbalancer/".length)}/`) === true &&
        Array.isArray(row.certificates) &&
        row.certificates.every((certificate: unknown) => ownCertificate(certificate, context.scope, true)) &&
        (store === null ||
          resource(store, context.scope, "elasticloadbalancing", "scope", null)?.startsWith("truststore/") === true)
      );
    },
  },
  // Tag keys carry no provider identity; the decoder already refuses an answer about another load balancer.
  "pq.elbv2.tag-keys": { list: false, key: null, check: ALWAYS },
  "pq.elbv2.ssl-policies": {
    list: true,
    key: (row) => text(row.name),
    check: (row, context) => row.name === slot(context, "listener", "sslPolicy"),
  },
  // One certificate can serve a listener both as its default and as an extra one: its role is part of its identity.
  "pq.elbv2.certificates": {
    list: true,
    key: (row) => (typeof row.certificateArn === "string" ? `${row.certificateArn} ${String(row.isDefault)}` : null),
    check: (row, { scope }) => ownCertificate(row.certificateArn, scope, true),
  },
  "pq.classic.load-balancers": {
    list: true,
    key: (row) => text(row.name),
    check: (row, { scope }) =>
      ((row.listeners as Row[] | null) ?? []).every((listener) => ownCertificate(listener.certificateId, scope, true)),
  },
  "pq.classic.policies": {
    list: true,
    key: (row) => text(row.name),
    check: (row, context) =>
      classicPolicyNames(context.values.loadBalancer?.listeners ?? null, context.limits).includes(String(row.name)),
  },
  "pq.cloudfront.distributions": {
    list: true,
    key: (row, { staged }) => text(staged.get(String(row.distribution))?.values.id),
    check: (row, { staged }) => staged.has(String(row.distribution)),
    answer: ownListing("DistributionSummary", "distribution", (row, { staged }) =>
      text(staged.get(String(row.distribution))?.values.id),
    ),
  },
  "pq.cloudfront.tenants": {
    list: true,
    key: (row) => text(row.id),
    check: (row, { scope }) => ownCertificate(row.customCertificateArn, scope, false),
    answer: ownListing("DistributionTenantSummary", "distribution-tenant", (row) => text(row.id)),
  },
  "pq.cloudfront.groups": {
    list: true,
    key: (row) => text(row.id),
    check: ALWAYS,
    answer: ownListing("ConnectionGroupSummary", "connection-group", (row) => text(row.id)),
  },
  "pq.cloudfront.distribution": {
    list: false,
    key: null,
    check: (row, context) =>
      row.id === slot(context, "parent", "id") &&
      ownCertificate((row.certificate as Row | null)?.acmCertificateArn ?? null, context.scope, false),
    answer: (root, _projection, context) =>
      cloudFrontId(root, context.scope, "distribution", slot(context, "parent", "id")) !== null,
  },
  // The answer names no resource ARN.
  "pq.cloudfront.origin-access-control": { list: false, key: null, check: ALWAYS },
  // Two identities: the origin itself (a global CloudFront vpcorigin ARN matching the id asked for, read from the
  // answer) and the regional ALB, NLB or EC2 instance behind it (the projected ARN), both in the run's partition.
  "pq.cloudfront.vpc-origin": {
    list: false,
    key: null,
    check: (row, context) => originBackend(row.arn, context.scope),
    answer: (root, _projection, context) =>
      cloudFrontId(root, context.scope, "vpcorigin", slot(context, "parent", "vpcOriginId")) !== null,
  },
};

function strings(value: unknown, out: Set<string>): Set<string> {
  if (typeof value === "string") out.add(value);
  else if (Array.isArray(value)) for (const item of value) strings(item, out);
  else if (value && typeof value === "object") for (const item of Object.values(value)) strings(item, out);
  return out;
}

// The ledger's own denial for a request, read without admitting it: the same checks in the same order. The broker's
// budgets (distinct items, a replayed item, the run meter) are applied only when it is null, so a budget never
// outranks an earlier reason and an inadmissible request spends nothing.
interface LedgerDenial {
  denial(request: AdmissionRequest, state: BrokerState, operation: Operation | undefined): Denial | null;
}

// The only holder of the session. Every AWS request is built from the frozen manifest by the frozen constructor,
// signed here, carried over the relay with TLS checked here, bounded, classified and projected before anything
// reaches the worker; the worker sees projected facts, receipts and opaque handles.
export class Broker {
  private readonly meter: Meter;
  private credentials: Credentials | null = null;
  private ledger: Admission | null = null;
  private scope: Scope | null = null;
  private identity: Identity | null = null;
  private state: BrokerState = { phase: "identity", acknowledged: false, mfaEligible: false, generation: 1 };
  private readonly handles = new Map<string, Minted>();
  private readonly pages = new Map<string, PageEntry>();
  private readonly markers = new Map<string, Set<string>>();
  private readonly identities = new Map<string, Set<string>>();
  private readonly items = new Map<string, Set<string>>();
  private readonly starts = new Set<string>();
  private readonly log: LocalRefusal[] = [];
  // Refusals of an operation the manifest does not have or a Region outside the run: counted toward the cap but kept
  // out of the sealed log, whose reader admits only the manifest's operations and the run's scopes.
  private diagnostics = 0;
  private mfa: MfaPort | null = null;
  private mfaUsed = false;
  private renewing: number | null = null;
  // The denied attempt whose retry is next: from the end of its renewal until that retry is admitted, no other read
  // can take its start or its budgets.
  private retryFor: number | null = null;
  private prompting: AbortController | null = null;
  private readonly lifetime = new AbortController();
  private halted: string | null = null;
  private discovering = false;
  private discovery: AttemptRecord | null = null;

  constructor(private readonly ports: BrokerPorts) {
    if (
      emitManifest(ports.manifest).sha256 !== ports.release.manifestSha256 ||
      emitAuthorityTable(ports.authorities).sha256 !== ports.release.authoritySha256
    )
      throw new Error("UNVERIFIED_RELEASE_ARTIFACTS");
    if (ports.regions.length === 0 || new Set(ports.regions).size !== ports.regions.length)
      throw new Error("INVALID_REGIONS");
    const partitions = new Set(ports.regions.map(partitionOf));
    if (partitions.size !== 1) throw new Error("INVALID_REGIONS");
    if (ports.manifest.operations.some(({ id, phase }) => phase === "inventory" && !Object.hasOwn(rowRules, id)))
      throw new Error("ROW_RULES_MISSING");
    this.meter = new Meter(ports.manifest.limits, ports.clock);
  }

  get attemptsStarted(): number {
    return this.meter.started;
  }

  // Handles the broker has issued to a worker and still holds.
  get issuedHandles(): number {
    return this.handles.size;
  }

  // The ledger's attempts, numbered from 1 as a report carries them. The discovery request, when a run made one, is
  // reported beside them: it ran before there was a scope to bind a ledger to.
  get records(): readonly AttemptRecord[] {
    return this.ledger?.records ?? [];
  }

  get discoveryRecord(): AttemptRecord | null {
    return this.discovery ? structuredClone(this.discovery) : null;
  }

  // Every local refusal of the run, the ledger's and the broker's own, in the order they were made.
  get refusals(): readonly LocalRefusal[] {
    return structuredClone(this.log);
  }

  get generation(): number {
    return this.state.generation;
  }

  // Credentials arrive from the source resolver and live only in this object.
  load(credentials: Credentials, mfa: MfaPort | null): void {
    if (this.credentials) throw new Error("SOURCE_ALREADY_LOADED");
    this.credentials = { ...credentials };
    this.mfa = mfa;
  }

  get signal(): AbortSignal {
    return this.lifetime.signal;
  }

  close(): void {
    this.lifetime.abort();
    this.prompting?.abort();
    this.credentials = null;
    this.handles.clear();
    this.pages.clear();
    this.halted ??= "closed";
  }

  private primaryScope(account: string): Scope {
    const region = this.ports.regions[0] ?? "";
    return { account, partition: partitionOf(region), region };
  }

  private bindingFor(scope: Scope): WorkerBinding {
    return { version: 1, command: this.ports.command, release: this.ports.release, scope };
  }

  // Before scope is known, one identity request outside the ledger: the bounded exception PLAN names. It is charged
  // to the run meter like every other send, claimed before the first wait, and a failure halts the run.
  async discover(): Promise<Identity> {
    if (this.discovering || this.ledger) throw new Error("DISCOVERY_ALREADY_RAN");
    this.discovering = true;
    const scope = this.primaryScope("000000000000");
    const operation = this.operation("sts.identity");
    const authority = this.authority(operation, scope);
    const found: { identity: Identity | null } = { identity: null };
    const outcome = await this.charged(false, async (wire) => {
      found.identity = await this.sendIdentity(operation, authority, scope, wire);
      return "complete";
    });
    const identity = found.identity;
    this.discovery = {
      run: this.ports.run,
      ordinal: 0,
      parent: "discovery",
      generation: this.state.generation,
      manifestSha256: this.ports.release.manifestSha256,
      operation: operation.id,
      scope: identity ? this.primaryScope(identity.account) : scope,
      page: null,
      outcome: outcome ?? "unavailable",
    };
    if (!identity) this.halt(`IDENTITY_${(outcome ?? "budget").toUpperCase()}`);
    return identity;
  }

  // Binds the run to one account and partition and reads identity through the ledger. A pinned run binds what the
  // person supplied; a discovered run must read back the same principal it discovered.
  async bind(account: string, expected: Identity | null): Promise<Identity> {
    if (this.ledger) throw new Error("SCOPE_ALREADY_BOUND");
    const scope = this.primaryScope(account);
    this.scope = scope;
    this.ledger = new Admission(
      this.ports.manifest,
      this.ports.authorities,
      this.bindingFor(scope),
      this.ports.run,
      this.ports.regions,
    );
    const identity = await this.ledgerIdentity(this.session(), false);
    if (identity.account !== account) this.halt("EXPECTED_ACCOUNT_MISMATCH", new OtherAccount(identity.account));
    if (identity.partition !== scope.partition) this.halt("EXPECTED_PARTITION_MISMATCH");
    if (expected && canonical(identity) !== canonical(expected)) this.halt("IDENTITY_CHANGED");
    this.identity = identity;
    return identity;
  }

  acknowledge(): void {
    if (!this.identity || this.halted) throw new BrokerHalted(this.halted ?? "SCOPE_UNBOUND");
    this.state = { ...this.state, phase: "inventory", acknowledged: true };
    this.meter.openInventory();
  }

  private halt(reason: string, error = new BrokerHalted(reason)): never {
    this.halted = reason;
    this.credentials = null;
    throw error;
  }

  private operation(id: string): Operation {
    const operation = this.ports.manifest.operations.find((candidate) => candidate.id === id);
    if (!operation) throw new Error("MANIFEST_OPERATION_MISSING");
    return operation;
  }

  private authority(operation: Operation, scope: Scope): Authority {
    const authority = this.ports.authorities.authorities.find(
      (row) =>
        row.id === operation.authority &&
        row.partition === scope.partition &&
        row.region === (operation.scope === "global" ? null : scope.region),
    );
    if (!authority) throw new Error("AUTHORITY_MISSING");
    return authority;
  }

  // Identity through the ledger, signed with the credentials given: the source's at bind, the freshly issued ones
  // after MFA, which are not installed until this read names the same principal.
  private async ledgerIdentity(credentials: Credentials, inventory: boolean): Promise<Identity> {
    const scope = this.scope;
    if (!this.ledger || !scope) throw new Error("SCOPE_UNBOUND");
    const found: { identity: Identity | null } = { identity: null };
    const request = this.request("sts.identity", "sts", scope, {}, {}, "root", null, null, null);
    const result = await this.admitCharged(inventory, request, async (op, auth, _admission, wire) => {
      found.identity = await this.sendIdentity(op, auth, scope, { ...wire, credentials: () => credentials });
      return "complete";
    });
    if (!found.identity) this.halt(result.kind === "refused" ? "IDENTITY_REFUSED" : "IDENTITY_FAILED");
    return found.identity;
  }

  private request(
    operation: string,
    authority: string,
    scope: Scope,
    input: Readonly<Record<string, string>>,
    handles: Readonly<Record<string, HandleReference>>,
    parent: string,
    page: HandleReference | null,
    pageNumber: number | null,
    retryOf: number | null,
  ): AdmissionRequest {
    return {
      worker: this.bindingFor(scope),
      operation,
      authority,
      input,
      handles,
      parent,
      page,
      pageNumber,
      retryOf,
    };
  }

  private externalRefusalCap(): number {
    return this.renewing !== null || this.retryFor !== null ? LOCAL_REFUSALS - 1 : LOCAL_REFUSALS;
  }

  private get refusalCount(): number {
    return this.log.length + this.diagnostics;
  }

  private note(operation: string, scope: Scope, reason: Denial): LocalRefusal {
    const refusal: LocalRefusal = {
      run: this.ports.run,
      manifestSha256: this.ports.release.manifestSha256,
      operation,
      scope: structuredClone(scope),
      reason,
    };
    const bound = this.scope;
    const sealable =
      this.ports.manifest.operations.some(({ id }) => id === operation) &&
      this.ports.regions.includes(scope.region) &&
      bound !== null &&
      scope.account === bound.account &&
      scope.partition === bound.partition;
    if (sealable) this.log.push(refusal);
    else this.diagnostics++;
    return refusal;
  }

  // Waits out the start spacing, then checks it again at the moment of the claim: a start another caller made while
  // this one slept sends it back to wait. A halt during any wait ends it.
  private async claimPace(): Promise<void> {
    for (;;) {
      await this.meter.pace();
      if (this.halted) throw new BrokerHalted(this.halted);
      if (this.meter.paced()) return;
    }
  }

  // After the last wait and with no await before the meter is charged: the ledger's denial against the state as it
  // is now, then the broker's own checks, then the run meter; only a request every one of them admits reaches the
  // ledger's callback, which charges the meter before any socket is asked for.
  private async admitCharged(
    inventory: boolean,
    request: AdmissionRequest,
    send: (
      operation: Operation,
      authority: Authority,
      admission: AttemptAdmission,
      wire: Wire,
    ) => Promise<AttemptOutcome>,
    hooks: {
      // A worker's read: held to the run's refusal cap and to a pending retry's hold.
      readonly worker?: boolean;
      // The broker's own reserved retry for an already-admitted attempt: not preempted by competing worker refusals.
      readonly reservedRetry?: boolean;
      readonly precheck?: () => Denial | null;
      readonly admitted?: (admission: AttemptAdmission) => void;
      readonly settled?: (outcome: AttemptOutcome, admission: AttemptAdmission) => void;
    } = {},
  ) {
    const ledger = this.ledger;
    if (!ledger) throw new Error("SCOPE_UNBOUND");
    await this.claimPace();
    // From here to the meter's charge, or to the refusal's record, nothing awaits: the cap, the state and every
    // budget are read and spent in one step, whatever other connections are waiting.
    if (hooks.worker && !hooks.reservedRetry && this.refusalCount >= this.externalRefusalCap())
      throw new WorkerOverrun("LOCAL_REFUSALS");
    const state = this.state;
    const operation = this.ports.manifest.operations.find(({ id }) => id === request.operation);
    const held = hooks.worker && this.retryFor !== null && request.retryOf !== this.retryFor;
    const denial =
      (ledger as unknown as LedgerDenial).denial(request, state, operation) ??
      (operation ? null : "operation") ??
      (held ? "phase" : null) ??
      hooks.precheck?.() ??
      (this.meter.available(inventory) ? null : "budget");
    if (denial !== null)
      return { kind: "refused" as const, refusal: this.note(request.operation, request.worker.scope, denial) };
    const result = await ledger.admit(request, state, async (op, auth, admission) => {
      const credentials = this.session();
      hooks.admitted?.(admission);
      return await this.metered(
        inventory,
        credentials,
        (wire) => send(op, auth, admission, wire),
        (outcome) => hooks.settled?.(outcome, admission),
      );
    });
    // The ledger's own check ran above with the same state and nothing in between; a refusal here means the two
    // disagree, and the run stops.
    if (result.kind === "refused") this.halt("ADMISSION_DISAGREES");
    if (this.halted) throw new BrokerHalted(this.halted);
    return result;
  }

  // Outside the ledger (discovery only): the same pace, meter and deadline.
  private async charged(inventory: boolean, send: (wire: Wire) => Promise<AttemptOutcome>) {
    await this.claimPace();
    if (!this.meter.available(inventory)) return null;
    return await this.metered(inventory, this.session(), send);
  }

  // One charged start: the credentials it was admitted with, one deadline from here to the end of the response, and
  // the meter slot given back only after every socket it opened has closed.
  private async metered(
    inventory: boolean,
    credentials: Credentials,
    send: (wire: Wire) => Promise<AttemptOutcome>,
    settled: (outcome: AttemptOutcome) => void = () => undefined,
  ): Promise<AttemptOutcome> {
    this.meter.charge();
    const deadlineMs = this.meter.budget(inventory);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), deadlineMs);
    const channels: Socket[] = [];
    let outcome: AttemptOutcome = "unavailable";
    try {
      outcome = await send({
        credentials: () => credentials,
        signal: controller.signal,
        deadlineMs,
        channels,
        bodies: [],
      });
    } catch (error) {
      outcome = controller.signal.aborted ? "timeout" : outcomeOf(error);
    } finally {
      clearTimeout(timer);
      controller.abort();
      await Promise.all(channels.map(closed));
      settled(outcome);
      this.meter.release();
    }
    return outcome;
  }

  private session(): Credentials {
    if (!this.credentials) throw new BrokerHalted(this.halted ?? "SOURCE_UNLOADED");
    return this.credentials;
  }

  // One HTTPS exchange over one relay socket. The relay is told only the authority id; the TLS name and chain are
  // checked here against the release's roots; a redirect is answered with nothing to follow.
  private relayTransport(authority: Authority, wire: Wire): Transport {
    return singleExchange(async (request: HttpRequest): Promise<HttpResponse> => {
      checkHttpRequest(request);
      if (request.host !== authority.tlsName) throw new TransportError("bad_request", "host is not the authority's");
      const expired = () => new TransportError("deadline", `no whole response from ${authority.tlsName}`);
      if (this.halted) throw new BrokerHalted(this.halted);
      if (wire.signal.aborted) throw expired();
      let channel: Socket;
      try {
        channel = await this.ports.channel(
          { v: 1, authority: authority.id, partition: authority.partition, region: authority.region },
          wire.signal,
        );
      } catch (error) {
        throw wire.signal.aborted ? expired() : error;
      }
      wire.channels.push(channel);
      if (this.halted) throw new BrokerHalted(this.halted);
      const response = await exchange(channel, authority.tlsName, request, this.ports.trust, wire.signal);
      wire.bodies.push(response.body);
      return response;
    });
  }

  private guarded(expected: NonNullable<ReturnType<typeof constructRequest>>, authority: Authority, wire: Wire) {
    const inner = this.relayTransport(authority, wire);
    const limits = this.ports.manifest.limits;
    const signed = canonicalRequest(
      {
        method: expected.method,
        host: expected.signing.host,
        path: expected.path,
        query: expected.query,
        headers: expected.headers,
        body: expected.body,
      },
      { amzDate: amzDate(this.ports.clock.now()) },
    );
    const transport: Transport = async (actual) => {
      validateHeaders(actual.headers, limits, true);
      if (
        actual.host !== expected.signing.host ||
        actual.method !== expected.method ||
        actual.path !== expected.path ||
        actual.queryString !== signed.queryString ||
        !actual.body.equals(expected.body) ||
        Object.entries(expected.headers).some(([key, value]) => actual.headers[key] !== value) ||
        !actual.headers.authorization?.includes(`/${expected.signing.region}/${expected.signing.service}/aws4_request`)
      )
        throw new Error("request disagrees with the frozen wire shape");
      return await inner({ ...actual, maxResponseBytes: Math.min(actual.maxResponseBytes, limits.wireBytes) });
    };
    return transport;
  }

  private async sendIdentity(operation: Operation, authority: Authority, scope: Scope, wire: Wire): Promise<Identity> {
    const limits = this.ports.manifest.limits;
    const expected = constructRequest(operation, authority, scope, {}, null, limits);
    if (!expected) throw new Error("identity request is empty");
    const guarded = this.guarded(expected, authority, wire);
    const transport: Transport = async (request) => {
      const response = await guarded(request);
      const outcome = classifyResponse(operation, response, limits);
      if (outcome === "expired") throw new RejectedSignIn();
      if (outcome !== "success") throw new AwsError("sts", operation.id, outcomeKind(outcome), 0, "Refused", null);
      return response;
    };
    const reply = await stsClient({
      transport,
      host: authority.tlsName,
      region: authority.signingRegion,
      deadlineMs: wire.deadlineMs,
      credentials: wire.credentials,
      now: () => this.ports.clock.now(),
    }).getCallerIdentity();
    const projected = validateProjection(
      "sts.identity",
      { account: reply.account, arn: reply.arn, userId: reply.userId, date: reply.date.toISOString() },
      limits,
    ) as { account: string; arn: string; userId: string };
    const identity = normalizeIdentity(projected);
    if (identity.partition !== scope.partition) throw new AwsError("sts", operation.id, "malformed", 0, "", null);
    return identity;
  }

  // GetSessionToken, from the frozen sts.mfa descriptor: its action and version, the device and the one code are
  // the only inputs, signed with the original long-term key.
  private async sendMfa(operation: Operation, authority: Authority, code: string, wire: Wire): Promise<Credentials> {
    const limits = this.ports.manifest.limits;
    const mfa = this.mfa;
    const { wire: shape } = operation;
    if (!mfa || shape.protocol !== "query" || shape.form.length !== 0) throw new Error("MFA_UNAVAILABLE");
    const transport = this.relayTransport(authority, wire);
    const client = queryClient({
      version: shape.version,
      flavor: "query",
      endpoint: { host: authority.tlsName, signingRegion: authority.signingRegion, signingName: "sts" },
      credentials: wire.credentials,
      now: () => this.ports.clock.now(),
      deadlineMs: wire.deadlineMs,
      transport: async (request) => {
        validateHeaders(request.headers, limits, true);
        return await transport({ ...request, maxResponseBytes: Math.min(request.maxResponseBytes, 64 * 1024) });
      },
    });
    const reply = await client.call(
      shape.action,
      { SerialNumber: mfa.serial, TokenCode: code, DurationSeconds: "900" },
      SESSION_TOKEN,
    );
    const issued = reply.value.Credentials;
    return {
      accessKeyId: issued.AccessKeyId,
      secretAccessKey: issued.SecretAccessKey,
      sessionToken: issued.SessionToken,
      expiration: issued.Expiration,
    };
  }

  accept(hello: WorkerBinding): boolean {
    const scope = this.scope;
    return (
      scope !== null &&
      this.halted === null &&
      hello.version === 1 &&
      hello.command === this.ports.command &&
      canonical(hello.release) === canonical(this.ports.release) &&
      canonical(hello.scope) === canonical(scope)
    );
  }

  private mint(consumer: string, producer: string, scope: Scope, values: Values, kind: "dependency" | "page") {
    const token = randomBytes(32).toString("base64url");
    const parent = createHash("sha256")
      .update(canonical([consumer, kind === "page" ? "page" : values]))
      .digest("hex")
      .slice(0, 32);
    return {
      token,
      binding: { producer, consumer, kind, parent, scope, run: this.ports.run, generation: this.state.generation },
    };
  }

  // The receipt the frozen derivation gives for one operation and scope, over the ledger and every local refusal:
  // the same derivation the report reader checks, so a budget refusal the broker made reads as partial in both.
  private receipt(operation: string, scope: Scope): Receipt {
    const ledger = this.ledger;
    if (!ledger) throw new Error("SCOPE_UNBOUND");
    return deriveReceipt(
      operation,
      scope,
      this.ports.release.manifestSha256,
      ledger.admissions,
      ledger.records,
      this.log,
    );
  }

  // A receipt for every operation and scope the run attempted or refused, in first-seen order, for the report.
  receipts(): readonly Receipt[] {
    const seen = new Map<string, { operation: string; scope: Scope }>();
    for (const entry of [...this.records, ...this.log]) {
      const key = receiptKey(entry.operation, entry.scope);
      if (!seen.has(key)) seen.set(key, { operation: entry.operation, scope: entry.scope });
    }
    return [...seen.values()].map(({ operation, scope }) => this.receipt(operation, scope));
  }

  // One worker read. The worker names an operation, a Region of the run, the handles it was given and a page handle;
  // the broker supplies the rest from its own tables. Only inventory reads enter: identity and MFA are the broker's
  // own, refused here before any wait, ledger check or charge.
  async read(hello: WorkerBinding, request: WorkerRequest): Promise<Reply<string, unknown>> {
    const bound = this.scope;
    if (!bound || !this.accept(hello)) throw new BrokerHalted(this.halted ?? "SCOPE_UNBOUND");
    if (this.refusalCount >= this.externalRefusalCap()) throw new WorkerOverrun("LOCAL_REFUSALS");
    const scope: Scope = { ...bound, region: request.region };
    const operation = this.ports.manifest.operations.find(({ id }) => id === request.operation);
    if (operation && operation.phase !== "inventory") {
      const refusal = this.note(request.operation, scope, "phase");
      return { kind: "refused", reason: refusal.reason, receipt: this.receipt(request.operation, scope) };
    }
    const lookup = (token: string): HandleReference =>
      this.handles.get(token)?.reference ?? {
        token,
        binding: { ...UNKNOWN, consumer: request.operation, parent: "", scope, run: "", generation: -1 },
      };
    const entry = request.page === null ? null : (this.pages.get(request.page) ?? null);
    // A continuation goes on with the dependencies its chain was read with, when the worker names the same ones, and
    // under the current generation: a renewal between two pages does not strand the chain.
    const chained =
      entry !== null &&
      !entry.used &&
      canonical(Object.keys(request.input).sort()) === canonical(Object.keys(entry.tokens).sort()) &&
      Object.entries(request.input).every(([name, token]) => entry.tokens[name]?.includes(token));
    let handles: Record<string, HandleReference>;
    let values: Record<string, Values>;
    let page: HandleReference | null;
    if (entry && chained) {
      const current = this.state.generation;
      handles = Object.fromEntries(
        Object.entries(entry.handles).map(([name, reference]) => [
          name,
          reference.binding.generation === current ? reference : this.rebind(reference, entry.values[name] ?? {}),
        ]),
      );
      values = { ...entry.values };
      page =
        entry.reference.binding.generation === current
          ? entry.reference
          : {
              token: randomBytes(32).toString("base64url"),
              binding: { ...entry.reference.binding, generation: current },
            };
    } else {
      handles = Object.fromEntries(Object.entries(request.input).map(([name, token]) => [name, lookup(token)]));
      values = {};
      for (const [name, token] of Object.entries(request.input)) {
        const minted = this.handles.get(token);
        if (minted) values[name] = minted.values;
      }
      page =
        request.page === null
          ? null
          : (entry?.reference ?? {
              token: request.page,
              binding: { ...UNKNOWN, kind: "page" as const, parent: "", scope, run: "", generation: -1 },
            });
    }
    const paged = operation?.pageAttempts !== null && operation?.pageAttempts !== undefined;
    const pageNumber = !paged ? null : request.page === null ? 1 : (entry?.number ?? 2);
    const first = Object.values(handles)[0];
    const parent = page ? page.binding.parent : first ? first.binding.parent : "root";
    const input = Object.fromEntries(Object.entries(handles).map(([name, reference]) => [name, reference.token]));
    const admission = this.request(
      request.operation,
      operation?.authority ?? "",
      scope,
      input,
      handles,
      parent,
      page,
      pageNumber,
      null,
    );
    const tokens: Record<string, readonly string[]> = Object.fromEntries(
      Object.entries(request.input).map(([name, token]) => [
        name,
        [...new Set([...(entry?.tokens[name] ?? []), token])],
      ]),
    );
    return await this.attempt(admission, values, entry?.marker ?? null, null, {
      tokens,
      entry: chained ? entry : null,
    });
  }

  // The same dependency under the current generation, from the broker's own values.
  private rebind(reference: HandleReference, values: Values): HandleReference {
    return this.mint(
      reference.binding.consumer,
      reference.binding.producer,
      reference.binding.scope,
      values,
      "dependency",
    );
  }

  // The logical item a read names: the same item whichever handle or generation names it.
  private itemKey(operation: Operation, request: AdmissionRequest): string {
    const scope = request.worker.scope;
    const place =
      operation.scope === "global" ? [scope.partition, scope.account] : [scope.partition, scope.account, scope.region];
    return canonical([operation.id, place, request.parent, request.pageNumber]);
  }

  // The broker's checks once the ledger has nothing against a read: the request must build from the frozen
  // constructor ("input"), a worker may start an item only once (its one retry is the broker's), and the distinct
  // items of an operation and Region are capped ("budget").
  private precheck(
    operation: Operation,
    request: AdmissionRequest,
    values: Readonly<Record<string, Values>>,
    marker: string | null,
  ): Denial | null {
    const scope = request.worker.scope;
    const authority = authorityFor(this.ports.authorities, operation, scope);
    try {
      if (
        !authority ||
        constructRequest(operation, authority, scope, values, marker, this.ports.manifest.limits) === null
      )
        return "input";
    } catch {
      return "input";
    }
    if (request.retryOf === null && this.starts.has(this.itemKey(operation, request))) return "budget";
    if (operation.distinctItems !== null) {
      const seen = this.items.get(canonical([operation.id, scope.region]));
      if (seen && !seen.has(request.parent) && seen.size >= operation.distinctItems) return "budget";
    }
    return null;
  }

  private admittedItem(operation: Operation, request: AdmissionRequest): void {
    if (request.retryOf === null) this.starts.add(this.itemKey(operation, request));
    if (operation.distinctItems === null) return;
    const key = canonical([operation.id, request.worker.scope.region]);
    const seen = this.items.get(key) ?? new Set<string>();
    seen.add(request.parent);
    this.items.set(key, seen);
  }

  private async attempt(
    request: AdmissionRequest,
    values: Readonly<Record<string, Values>>,
    marker: string | null,
    retryOf: number | null,
    chain: { readonly tokens: Readonly<Record<string, readonly string[]>>; readonly entry: PageEntry | null },
  ): Promise<Reply<string, unknown>> {
    const scope = request.worker.scope;
    const current = { ...request, retryOf };
    const operation = this.ports.manifest.operations.find(({ id }) => id === request.operation);
    let projection: unknown;
    let next: string | null = null;
    const result = await this.admitCharged(
      true,
      current,
      async (op, authority, _admission, wire): Promise<AttemptOutcome> => {
        const limits = this.ports.manifest.limits;
        const staged = new Map<string, Minted>();
        const read = await readInventory(op, authority, scope, values, marker, {
          limits,
          credentials: wire.credentials,
          transport: this.relayTransport(authority, wire),
          now: () => this.ports.clock.now(),
          handle: (consumer, handleValues) => {
            const minted = this.mint(consumer, op.id, scope, handleValues, "dependency");
            staged.set(minted.token, { reference: minted, values: structuredClone(handleValues) });
            return minted.token;
          },
        });
        if (read.kind === "skipped") return "protocol";
        if (read.kind === "absent") return "absent";
        if (read.kind === "failed") return failure(read.reason);
        const key = canonical([op.id, scope, request.parent]);
        const seen = this.markers.get(key) ?? new Set<string>(marker === null ? [] : [marker]);
        if (read.next !== null && seen.has(read.next)) return "protocol";
        const checked = this.checkRows(
          op,
          key,
          { scope, values, staged, limits },
          read.projection,
          read.next,
          wire.bodies.at(-1) ?? null,
        );
        if (!checked) return "protocol";
        if (read.next !== null) seen.add(read.next);
        this.markers.set(key, seen);
        const kept = strings(checked.projection, new Set());
        for (const [token, minted] of staged) if (kept.has(token)) this.handles.set(token, minted);
        const known = this.identities.get(key) ?? new Set<string>();
        for (const identity of checked.keys) known.add(identity);
        this.identities.set(key, known);
        projection = checked.projection;
        next = read.next;
        return "complete";
      },
      {
        worker: true,
        reservedRetry: retryOf !== null && retryOf === this.retryFor,
        precheck: () => (operation ? this.precheck(operation, current, values, marker) : null),
        admitted: () => {
          if (operation) this.admittedItem(operation, current);
          if (retryOf === null && chain.entry) chain.entry.used = true;
          if (retryOf !== null && retryOf === this.retryFor) this.retryFor = null;
        },
        settled: (outcome, admission) => {
          if (outcome === "denied" && retryOf === null && operation)
            this.claimRenewal(admission.ordinal, operation, current);
        },
      },
    );
    if (result.kind === "refused") {
      return { kind: "refused", reason: result.refusal.reason, receipt: this.receipt(request.operation, scope) };
    }
    const attempt = result.attempt;
    const outcome = attempt.outcome;
    if (outcome === "throttled" && retryOf === null) {
      return this.attempt(request, values, marker, attempt.ordinal, chain);
    }
    if (outcome === "denied" && this.renewing === attempt.ordinal && (await this.renew())) {
      try {
        return await this.attempt(this.refresh(request, values), values, marker, attempt.ordinal, chain);
      } finally {
        if (this.retryFor === attempt.ordinal) this.retryFor = null;
      }
    }
    const receipt = this.receipt(request.operation, scope);
    if (outcome === "complete") {
      let handle: string | null = null;
      if (next !== null) {
        const minted = this.mint(request.operation, request.operation, scope, {}, "page");
        const reference = { token: minted.token, binding: { ...minted.binding, parent: request.parent } };
        this.pages.set(minted.token, {
          reference,
          marker: next,
          number: (request.pageNumber ?? 1) + 1,
          handles: request.handles,
          values,
          tokens: chain.tokens,
          used: false,
        });
        handle = minted.token;
      }
      return { kind: "completed", projection, attempt, next: handle as Handle<string, "page"> | null, receipt };
    }
    if (outcome === "absent") return { kind: "absent", attempt, receipt };
    return { kind: "failed", reason: outcome, attempt, receipt };
  }

  // Holds every row of a provider answer to the operation's rule (and, where the decoder drops an identity, the answer
  // itself), drops a row whose identity the chain already read, and refuses a non-empty page that brought nothing new
  // and an empty page that names a next one: null is a protocol failure and nothing is issued.
  private checkRows(
    operation: Operation,
    chain: string,
    context: RowContext,
    projection: unknown,
    next: string | null,
    body: Buffer | null,
  ) {
    const rule = rowRules[operation.id];
    if (!rule) return null;
    if (rule.answer) {
      let root: XmlElement;
      try {
        if (!body) return null;
        root = parseXmlBody(body);
      } catch {
        return null;
      }
      if (!rule.answer(root, projection, context)) return null;
    }
    if (!rule.list) {
      if (projection !== null && !rule.check(projection as Row, context)) return null;
      return { projection, keys: [] as string[] };
    }
    if (!Array.isArray(projection)) return null;
    if (projection.length === 0 && next !== null) return null;
    const known = this.identities.get(chain) ?? new Set<string>();
    const keys: string[] = [];
    const rows: unknown[] = [];
    for (const row of projection as Row[]) {
      if (!rule.check(row, context)) return null;
      const key = rule.key?.(row, context) ?? null;
      if (rule.key && key === null) return null;
      if (key !== null && (known.has(key) || keys.includes(key))) continue;
      if (key !== null) keys.push(key);
      rows.push(row);
    }
    if (projection.length > 0 && rows.length === 0) return null;
    return { projection: rows, keys };
  }

  // Whether the denied item's retry and the renewal's two control reads all fit, counted as the ledger counts them:
  // run starts, each family's aggregate and regional budget, the operation's page attempts, and the identity and MFA
  // allowances. The denied attempt itself is not in the ledger yet when this runs, so it is counted here.
  private renewalFits(operation: Operation, request: AdmissionRequest): boolean {
    const ledger = this.ledger;
    const bound = this.scope;
    if (!ledger || !bound || this.meter.remaining < 3) return false;
    const manifest = this.ports.manifest;
    const find = (id: string) => manifest.operations.find((candidate) => candidate.id === id);
    const scope = request.worker.scope;
    const entries = [
      ...ledger.records.map(({ operation: id, scope: at }) => ({ id, at })),
      { id: operation.id, at: scope },
      { id: operation.id, at: scope },
      { id: "sts.mfa", at: bound },
      { id: "sts.identity", at: bound },
    ];
    const same = (candidate: Operation, a: Scope, b: Scope) =>
      candidate.scope === "global"
        ? a.partition === b.partition && a.account === b.account
        : canonical(a) === canonical(b);
    for (const { id, at } of entries.slice(-4)) {
      const planned = find(id);
      if (!planned) return false;
      const budget = manifest.familyLimits[planned.family];
      const family = entries.filter((entry) => find(entry.id)?.family === planned.family);
      if (family.length > budget.aggregate) return false;
      if (family.filter((entry) => same(planned, entry.at, at)).length > budget.regional) return false;
    }
    if (
      operation.pageAttempts !== null &&
      entries.filter((entry) => entry.id === operation.id && same(operation, entry.at, scope)).length >
        operation.pageAttempts
    )
      return false;
    const count = (id: string) => entries.filter((entry) => entry.id === id).length;
    return (
      count("sts.identity") <= manifest.limits.identityAttempts &&
      count("sts.mfa") <= manifest.limits.mfaIssuanceAttempts
    );
  }

  // Decided when the denied attempt settles, before its meter slot is given back, so no other read starts between
  // the denial and the pause: a long-term IAM user key with a configured device, a command whose manifest admits the
  // MFA read, the inventory window still open, and room in every budget for the code, the fresh identity and the
  // retry. From here to the retry's admission no other read can spend them.
  private claimRenewal(ordinal: number, operation: Operation, request: AdmissionRequest): void {
    const credentials = this.credentials;
    const left = this.meter.windowLeft();
    if (
      !this.mfa ||
      this.mfaUsed ||
      this.renewing !== null ||
      this.halted !== null ||
      this.refusalCount >= LOCAL_REFUSALS ||
      this.identity?.kind !== "iam-user" ||
      !credentials ||
      credentials.sessionToken !== undefined ||
      !this.ports.manifest.operations.some(
        ({ id, commands }) => id === "sts.mfa" && commands.includes(this.ports.command),
      ) ||
      (left !== null && left <= 0) ||
      !this.renewalFits(operation, request)
    )
      return;
    this.mfaUsed = true;
    this.renewing = ordinal;
    this.state = { ...this.state, phase: "mfa", mfaEligible: true };
  }

  // A denied read by an IAM user's long-term key with a configured device: one disclosed code, one GetSessionToken
  // with the original key, a fresh identity signed with the issued session that must name the same principal, and a
  // new generation. Inventory is held for the whole renewal; every handle issued before it is refused from then on.
  private async renew(): Promise<boolean> {
    const mfa = this.mfa;
    const identity = this.identity;
    const scope = this.scope;
    try {
      if (!mfa || !identity || !scope) return false;
      const code = await this.prompt(mfa);
      if (this.halted) throw new BrokerHalted(this.halted);
      if (code === null || !/^\d{6}$/.test(code)) return false;
      const issued: { credentials: Credentials | null } = { credentials: null };
      const request = this.request("sts.mfa", "sts", scope, {}, {}, "root", null, null, null);
      await this.admitCharged(true, request, async (op, authority, _admission, wire) => {
        issued.credentials = await this.sendMfa(op, authority, code, wire);
        return "complete";
      });
      if (!issued.credentials) return false;
      this.state = { ...this.state, phase: "identity", generation: this.state.generation + 1 };
      const fresh = await this.ledgerIdentity(issued.credentials, true);
      if (canonical(fresh) !== canonical(identity)) this.halt("IDENTITY_CHANGED");
      this.credentials = issued.credentials;
      // The retry's hold starts before inventory reopens, with nothing awaited in between.
      this.retryFor = this.renewing;
      this.state = { ...this.state, phase: "inventory" };
      return true;
    } finally {
      this.renewing = null;
      if (this.halted === null && this.state.phase !== "inventory") this.state = { ...this.state, phase: "inventory" };
    }
  }

  // The pause and the prompt share one signal: whichever ends first (an answer, the pause, the run's close) cancels
  // the other, so neither a timer nor a terminal listener outlives it.
  private async prompt(mfa: MfaPort): Promise<string | null> {
    const limits = this.ports.manifest.limits;
    const paused = this.ports.clock.monotonic();
    const ended = new AbortController();
    this.prompting = ended;
    try {
      const code = mfa.code(ended.signal).catch(() => null);
      const pause = this.ports.clock.sleep(limits.mfaPauseMs, ended.signal).then(() => null);
      return await Promise.race([code, pause]);
    } finally {
      ended.abort();
      this.prompting = null;
      this.meter.excuse(Math.min(this.ports.clock.monotonic() - paused, limits.mfaPauseMs));
    }
  }

  // The denied item again, at the new generation: its handles, and its page when it was a later page, are reissued
  // from the broker's own values under the same parent, page number and budgets.
  private refresh(request: AdmissionRequest, values: Readonly<Record<string, Values>>): AdmissionRequest {
    const handles: Record<string, HandleReference> = {};
    const input: Record<string, string> = {};
    for (const [name, reference] of Object.entries(request.handles)) {
      const minted = this.mint(
        reference.binding.consumer,
        reference.binding.producer,
        reference.binding.scope,
        values[name] ?? {},
        "dependency",
      );
      handles[name] = minted;
      input[name] = minted.token;
    }
    const page = request.page && {
      token: randomBytes(32).toString("base64url"),
      binding: { ...request.page.binding, generation: this.state.generation },
    };
    return { ...request, handles, input, page };
  }
}

function closed(socket: Socket): Promise<void> {
  if (socket.closed) return Promise.resolve();
  return new Promise((resolve) => {
    socket.destroy();
    if (socket.closed) resolve();
    else socket.once("close", () => resolve());
  });
}

// An admitted attempt is one HTTP exchange: a client that tried a second one on the same attempt is refused.
export function singleExchange(transport: Transport): Transport {
  let used = false;
  return (request) => {
    if (used) return Promise.reject(new TransportError("bad_request", "one exchange per admitted attempt"));
    used = true;
    return transport(request);
  };
}

function outcomeKind(outcome: ReturnType<typeof classifyResponse>) {
  if (outcome === "denied") return "denied" as const;
  if (outcome === "throttled") return "throttled" as const;
  if (outcome === "unavailable") return "server" as const;
  return "malformed" as const;
}

// The response header fields a reply may carry, counted as they arrived, before repeated names are merged.
const RESPONSE_FIELDS = 64;

// HTTP/1.1 inside TLS inside the relay socket, under the attempt's one deadline. The response's body is bounded by the
// request's cap before it is read; parser errors, an upgrade, too many header fields and a body cut short are
// framing failures.
export function exchange(
  channel: Socket,
  servername: string,
  request: HttpRequest,
  trust: BrokerTrust,
  signal: AbortSignal,
): Promise<HttpResponse> {
  return new Promise<HttpResponse>((resolve, reject) => {
    let settled = false;
    let secure: TLSSocket | null = null;
    const finish = (action: () => void) => {
      if (settled) return;
      settled = true;
      signal.removeEventListener("abort", onAbort);
      secure?.destroy();
      channel.destroy();
      action();
    };
    const onAbort = () =>
      finish(() => reject(new TransportError("deadline", `no whole response from ${servername}`, servername)));
    if (signal.aborted) {
      onAbort();
      return;
    }
    signal.addEventListener("abort", onAbort, { once: true });
    secure = tlsConnect({
      socket: channel,
      servername,
      host: servername,
      ca: [...trust.roots],
      rejectUnauthorized: true,
      minVersion: "TLSv1.2",
      ALPNProtocols: ["http/1.1"],
    });
    const tlsSocket = secure;
    tlsSocket.once("error", () =>
      finish(() => reject(new TransportError("network", `TLS to ${servername} failed`, servername))),
    );
    tlsSocket.once("secureConnect", () => {
      const headers: Record<string, string> = { ...request.headers };
      if (request.body.length > 0 || request.method === "POST") headers["content-length"] = String(request.body.length);
      const outgoing = httpRequest({
        createConnection: () => tlsSocket,
        host: servername,
        method: request.method,
        path: request.queryString === "" ? request.path : `${request.path}?${request.queryString}`,
        headers,
        insecureHTTPParser: false,
        maxHeaderSize: MAX_RESPONSE_HEADER_BYTES,
      });
      outgoing.once("error", (error: Error & { code?: string }) =>
        finish(() =>
          reject(
            typeof error.code === "string" && error.code.startsWith("HPE_")
              ? new FramingError(`response from ${servername} was not HTTP/1.1 this reader accepts`)
              : new TransportError("network", `request to ${servername} failed`, servername),
          ),
        ),
      );
      outgoing.once("upgrade", (_response: IncomingMessage, socket: Socket) => {
        socket.destroy();
        finish(() => reject(new FramingError(`response from ${servername} switched protocols`)));
      });
      outgoing.once("response", (response: IncomingMessage) => {
        const status = response.statusCode ?? 0;
        if (response.rawHeaders.length / 2 > RESPONSE_FIELDS) {
          response.destroy();
          finish(() => reject(new FramingError(`response from ${servername} carried too many header fields`)));
          return;
        }
        if (status >= 300 && status < 400) {
          // Never followed: the status reaches the classifier, the location and body do not.
          response.destroy();
          finish(() => resolve({ status, headers: {}, body: Buffer.alloc(0) }));
          return;
        }
        readBounded(response, request.maxResponseBytes, response.headers["content-length"]).then(
          (body) =>
            finish(() =>
              response.complete
                ? resolve({ status, headers: headerObject(response.rawHeaders), body })
                : reject(new FramingError(`response from ${servername} ended before its body did`)),
            ),
          (error: unknown) =>
            finish(() =>
              reject(
                error instanceof TransportError
                  ? error
                  : response.complete
                    ? new TransportError("network", `response from ${servername} failed`)
                    : new FramingError(`response from ${servername} ended before its body did`),
              ),
            ),
        );
      });
      outgoing.end(request.body);
    });
  });
}
