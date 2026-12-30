import { z } from "zod";
import type { AwsCaller } from "../install/aws-call.js";
import { AwsCallError } from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { readExecutedStack } from "../install/context.js";
import { STACK_NAMES, type WHERE_DNS_LIVES } from "../install/contract.js";
import {
  type ClosestPublicZoneCut,
  checkDnsAnswerConflict,
  type DnsAnswerExpectation,
  type DnsCutEvidence,
  dnsCutEvidenceOf,
  resolveClosestPublicZoneCut,
} from "../install/dns-cut.js";
import { DELEGATION_TTL_SECONDS, listDnsRecords } from "../install/dns-records.js";
import { StackResourceId } from "../install/stack-resource-id.js";
import {
  type AddressFacts,
  type AddressReads,
  type ApprovedDnsZone,
  addressReads,
  addressZoneRead,
  type CheckContext,
  type EdgeNetwork,
  hostedZone,
  keptZoneWords,
  type OwnAddress,
  type PublicZoneRead,
  readAccountZoneCut,
} from "../launch/address.js";
import { parentDelegationTtl } from "../launch/delegation-ttl.js";
import { type DnsEnv, DnsUnreadable, normaliseName } from "../launch/dns.js";
import { delegationProblem } from "../launch/edge-checks.js";
import { launchLog } from "../launch/log.js";
import { Refusal } from "../launch/respond.js";
import { consoleHostnameFor, registrableDomain, signingHostnameFor } from "../model/hostnames.js";
import { dnsChangeJournal } from "./dns-change-journal.js";
import { renderDnsHandoff } from "./dns-handoff.js";
import { publicDnsFrom } from "./doh.js";
import { completedAddressStatus, edgeAliasTarget } from "./edge-alias.js";
import type { SetupAdvice } from "./edge-network.js";
import { raiseSetupRefusal } from "./refusal.js";
import { describeEachResource } from "./stack-reads.js";

// THE ADDRESS ACTS' READS, MADE BY SETUP. A refusal is an answer, not an error: it is returned as one sentence that
// names the fix, and the act that needed the values is refused before anything is built (src/setup/resolve.ts marks
// them unread and refuses the default).

// What the walk prints after a refusal it cannot fix itself: there is no stack to retry, only the next run.
export const SETUP_RETRY = "run warden setup again";

// Generous: DNS questions, and the controller discovery's pages of roles.
export const ADDRESS_READ_BUDGET_MS = 120_000;

type WhereDnsLives = (typeof WHERE_DNS_LIVES)[number];

export type AddressRead<T> = { ok: true; value: T } | { ok: false; why: string; refused: boolean };

// The four reads an address act makes, each of which can fail alone.
export type FactGroup = "zone" | "network" | "controller" | "pager";

// `failed` names, for each read that failed, what it was reading, the call and the error. The values that read would
// have given are empty, and the others are as read. `zoneName` is the Route 53 zone ExistingZoneId names. `dnsUnread`
// says public DNS could not be read here, which costs the delegation check A09 makes and nothing Route 53 answers.
export type ReadFacts = AddressFacts & {
  dnsUnread: string | null;
  zoneName?: string;
  owned?: string[];
  failed?: Partial<Record<FactGroup, string>>;
};

export interface AddressReadDeps {
  aws: AwsCaller;
  region: string;
  account: string;
  installId?: string | undefined;
  scopedInstaller?: boolean;
  controllerServiceAccount?: string;
  /** Approval can verify DNS before the own-network stack exists. */
  zoneOnly?: true;
  dns?: DnsEnv;
  https?: DnsEnv | null;
  now?: () => number;
  /** Optional cut provenance store so A09 can persist the observed parent NS TTL for removal. */
  recordDnsCut?: (evidence: DnsCutEvidence) => void;
  readDnsCut?: (domain: string) => DnsCutEvidence | null;
  /** Whether the last change setup sent to this stack (by ARN) is one AWS put back, so the stack stands as before. */
  putBack?: (stackId: string) => boolean;
}

export interface AddressQuestion {
  zone: string;
  whereDnsLives: WhereDnsLives;
  cluster: string;
  // ECS: the network is Warden's own, read from stack wardensec-ecs, and no cluster is read.
  hosting?: "ecs";
}

/** The delegation, and the parent's NS TTL when it is longer than the one setup asks for. */
export interface Delegated {
  nameServers: string[];
  parentNsTtl?: number;
}

export interface DelegationQuestion {
  zone: string;
  whereDnsLives: WhereDnsLives;
  zoneId: string;
  polling?: boolean;
}

// The interface src/setup/resolve.ts reads through, so its own client stays the read-only one it was given and a test
// can answer for the network without one.
export interface AddressReader {
  facts(q: AddressQuestion): Promise<AddressRead<ReadFacts>>;
  delegation(q: DelegationQuestion): Promise<AddressRead<Delegated>>;
}

function deadDns(why: string): DnsEnv {
  return { client: { query: () => Promise.reject(new DnsUnreadable(why)) }, resolvers: [] };
}

function dnsOf(deps: AddressReadDeps): Promise<DnsEnv | DnsUnreadable> {
  return publicDnsFrom({
    ...(deps.dns === undefined ? {} : { udp: deps.dns }),
    ...(deps.https !== undefined ? { https: deps.https } : deps.dns === undefined ? {} : { https: null }),
  });
}

function contextOf(deps: AddressReadDeps, dns: DnsEnv): CheckContext {
  const now = deps.now ?? Date.now;
  return {
    aws: deps.aws,
    dns,
    region: deps.region,
    account: deps.account,
    stackId: "",
    functionName: "wardensec-setup",
    now,
    sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
    deadlineMs: now() + ADDRESS_READ_BUDGET_MS,
    // The helper's log lines went to its own log group.
    log: launchLog(() => undefined),
    ownAddress: (zoneId) => ownAddress(deps, zoneId),
    ownZoneId: () => ownZoneId(deps),
    ...(deps.scopedInstaller ? { approvedZone: (domain: string) => readApprovedDnsZone(deps.aws, domain) } : {}),
  };
}

const StackResources = z.object({
  StackResources: z.array(
    z.object({
      ResourceType: z.string(),
      ResourceStatus: z.string(),
      PhysicalResourceId: StackResourceId.optional(),
    }),
  ),
});

// The two names the install's own console endpoint stack holds a record at: its ConsoleAddress and SignerAddress
// resources, each asked for by its own logical id (which names one resource, so the answer is never cut at a hundred),
// whose physical id is the record's name. A resource that is gone, failed or deleted holds nothing, and a stack that
// does not exist holds no name.
async function ownAddress(deps: AddressReadDeps, zoneId: string): Promise<OwnAddress | null> {
  if (!deps.installId) return null;
  const stack = await readExecutedStack(deps.aws as ReadOnlyAws, STACK_NAMES.edge);
  if (!stack || stack.parameters.InstallId !== deps.installId || stack.parameters.ZoneId !== zoneId) return null;
  if (!completedAddressStatus(stack.status, deps.putBack?.(stack.id) === true))
    throw new Refusal(`Cannot verify the address records: ${stack.name} is ${stack.status}.`);
  const arn = stack.outputs.AlbArn;
  if (!arn) return null;
  const alb = await edgeAliasTarget(deps.aws, arn);
  if (!alb) return null;
  const names: string[] = [];
  const reads = ["ConsoleAddress", "SignerAddress"].map((logicalId) => ({ stack: stack.id, logicalId }));
  for (const found of await describeEachResource(deps.aws, reads, StackResources)) {
    for (const r of found?.StackResources ?? []) {
      const settled = completedAddressStatus(r.ResourceStatus);
      if (r.ResourceType === "AWS::Route53::RecordSet" && settled && (r.PhysicalResourceId ?? "") !== "") {
        names.push(r.PhysicalResourceId ?? "");
      }
    }
  }
  return names.length === 0 ? null : { names, target: alb.DNSName, targetZone: alb.CanonicalHostedZoneId };
}

const MESSAGE_CHARS = 200;

// What went wrong, in words that name it: for an AWS call the service, the API and the error code AWS answered with;
// for anything else the kind of error, its code when it has one, and the start of its message. Never "a read failed".
export function failureOf(e: unknown): string {
  if (e instanceof Refusal || e instanceof DnsUnreadable) return e.sentence;
  if (e instanceof AwsCallError) return e.message;
  if (e instanceof Error) {
    const code = (e as { code?: unknown }).code;
    const kind = typeof code === "string" && code !== e.name ? `${e.name} ${code}` : e.name;
    const printable = [...e.message].map((c) => (c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127 ? " " : c)).join("");
    const message = printable.replace(/\s+/g, " ").trim().slice(0, MESSAGE_CHARS);
    return message === "" ? kind : `${kind}: ${message}`;
  }
  return `something that is not an error was thrown (${typeof e})`;
}

async function answered<T>(read: () => Promise<T>): Promise<AddressRead<T>> {
  try {
    return { ok: true, value: await read() };
  } catch (e) {
    return { ok: false, why: failureOf(e), refused: e instanceof Refusal };
  }
}

// What each read was reading, for the sentence that names its failure.
function groupLabel(g: FactGroup, q: AddressQuestion): string {
  switch (g) {
    case "zone":
      return `Route 53 for ${q.zone}`;
    case "network":
      return q.hosting === "ecs"
        ? `Warden's own network, stack ${STACK_NAMES.runtime}`
        : `the network of cluster ${q.cluster}`;
    case "controller":
      return `the load balancer controller on cluster ${q.cluster}`;
    case "pager":
      return "the hub's pager topic";
  }
}

const GROUPS: readonly FactGroup[] = ["zone", "network", "controller", "pager"];

// A refusal is a fact about the estate that no typed value changes, and it stops the act whichever read made it. Any
// other failure stays with the read that made it.
function factsOf(
  reads: Pick<AddressReads, "zone"> & Partial<Omit<AddressReads, "zone">>,
  q: AddressQuestion,
  dnsUnread: string | null,
): AddressRead<ReadFacts> {
  for (const g of GROUPS) {
    const r = reads[g];
    if (r?.ok === false && r.error instanceof Refusal) return { ok: false, why: r.error.sentence, refused: true };
  }
  const failed: Partial<Record<FactGroup, string>> = {};
  for (const g of GROUPS) {
    const r = reads[g];
    if (r?.ok === false) failed[g] = `${groupLabel(g, q)}: ${failureOf(r.error)}`;
  }
  const net = reads.network?.ok ? reads.network.value : undefined;
  const controller = reads.controller?.ok ? reads.controller.value : undefined;
  return {
    ok: true,
    value: {
      VpcId: net?.VpcId ?? "",
      ClusterSecurityGroupId: net?.ClusterSecurityGroupId ?? "",
      InternetGatewayId: net?.InternetGatewayId ?? "",
      EdgeSubnetCidrs: net?.EdgeSubnetCidrs ?? "",
      EdgeAvailabilityZones: net?.EdgeAvailabilityZones ?? "",
      ControllerRoleArn: controller?.roleArn ?? "",
      ControllerServiceAccount: controller?.serviceAccount ?? "",
      PagerTopicArn: reads.pager?.ok ? reads.pager.value : "",
      ExistingZoneId: reads.zone.ok ? reads.zone.value.id : "",
      ...(reads.zone.ok && reads.zone.value.name !== "" ? { zoneName: reads.zone.value.name } : {}),
      ...(reads.zone.ok && reads.zone.value.owned ? { owned: reads.zone.value.owned } : {}),
      dnsUnread,
      ...(Object.keys(failed).length === 0 ? {} : { failed }),
    },
  };
}

export function addressReader(deps: AddressReadDeps): AddressReader {
  return {
    facts: async (q) => {
      let dns: DnsEnv | DnsUnreadable;
      try {
        dns = await dnsOf(deps);
      } catch (e) {
        return { ok: false, why: `public DNS: ${failureOf(e)}`, refused: false };
      }
      const unread = dns instanceof DnsUnreadable ? dns.sentence : null;
      const props = { ClusterName: q.cluster, WhereDnsLives: q.whereDnsLives, ZoneName: q.zone };
      const ctx = contextOf(deps, unread === null ? (dns as DnsEnv) : deadDns(unread));
      if (deps.zoneOnly) return factsOf({ zone: await addressZoneRead(ctx, props, unread ?? undefined) }, q, unread);
      const own = q.hosting === "ecs" ? () => ecsNetwork(deps.aws) : undefined;
      return factsOf(
        await addressReads(ctx, props, unread ?? undefined, own, deps.controllerServiceAccount),
        q,
        unread,
      );
    },
    delegation: (q) => answered(() => readDelegation(deps, q)),
  };
}

/**
 * The edge's network on ECS: the VPC, the console tasks' security group, the internet gateway and the two free ranges
 * and zones the ECS stack keeps for the load balancer, each one of its outputs. A stack that is not there yet is a
 * refusal that names A05e, which builds it.
 */
export async function ecsNetwork(aws: AwsCaller): Promise<EdgeNetwork> {
  const stack = await readExecutedStack(aws as ReadOnlyAws, STACK_NAMES.runtime);
  if (stack === null)
    throw new Refusal(
      `stack ${STACK_NAMES.runtime} does not exist yet: run A05e, which builds Warden's ECS network, first.`,
    );
  if (!/^(CREATE|UPDATE)_COMPLETE$/.test(stack.status))
    throw new Refusal(
      `stack ${STACK_NAMES.runtime} is ${stack.status}: A05e has not finished building Warden's ECS network.`,
    );
  const o = stack.outputs;
  return {
    VpcId: o.VpcId ?? "",
    ClusterSecurityGroupId: o.ConsoleSecurityGroupId ?? "",
    InternetGatewayId: o.InternetGatewayId ?? "",
    EdgeSubnetCidrs: o.EdgeSubnetCidrs ?? "",
    EdgeAvailabilityZones: o.EdgeAvailabilityZones ?? "",
  };
}

// A09's read: the zone A08 made (or found) has four name servers, and public DNS delegates the name to exactly those.
async function readDelegation(deps: AddressReadDeps, q: DelegationQuestion): Promise<Delegated> {
  const retry = q.polling === true ? "" : `, then ${SETUP_RETRY}`;
  const wanted = normaliseName(q.zone);
  const approvedZone = deps.scopedInstaller ? await readApprovedDnsZone(deps.aws, wanted) : null;
  if (approvedZone && (q.zoneId !== approvedZone.id || q.whereDnsLives !== approvedZone.where))
    throw new Refusal(
      `A02 approved ${approvedZone.where} for ${wanted} using Route 53 zone ${approvedZone.id}. Use the approved DNS answers to resume setup.`,
    );
  const zone = { id: q.zoneId, ...(await hostedZone(deps.aws, q.zoneId)) };
  const matches =
    q.whereDnsLives === "elsewhere" ? zone.name === wanted : zone.name === wanted || wanted.endsWith(`.${zone.name}`);
  if (!matches) {
    throw new Refusal(
      `Route 53 zone ${q.zoneId} is the zone for ${zone.name}, not for ${wanted}. Check the answer zone${retry}.`,
    );
  }
  if (zone.nameServers.length !== 4) {
    throw new Refusal(
      `Route 53 zone ${zone.name} lists ${zone.nameServers.length} name servers instead of 4. Check the zone in Route 53${retry}.`,
    );
  }
  if (q.whereDnsLives === "elsewhere") {
    const apex = (await listDnsRecords(deps.aws, q.zoneId)).filter(
      (r) => r.Type === "NS" && normaliseName(r.Name) === wanted,
    );
    if (apex.length !== 1 || apex[0]?.TTL === undefined || apex[0].TTL > DELEGATION_TTL_SECONDS) {
      const actual =
        apex.length === 1 && apex[0]?.TTL !== undefined
          ? `has an apex NS TTL of ${apex[0].TTL} seconds`
          : "has no readable apex NS TTL";
      throw new Refusal(
        `Route 53 zone ${q.zoneId} ${actual} for ${wanted}. Lower the zone's apex NS TTL in Route 53 to ${DELEGATION_TTL_SECONDS} seconds or less${retry}.`,
      );
    }
  }
  const dns = await dnsOf(deps);
  if (dns instanceof DnsUnreadable) {
    throw new DnsUnreadable(
      `${dns.sentence}. Route 53 zone ${zone.id} lists ${zone.nameServers.join(",")}: once public DNS asks exactly these for ${wanted}, type --parameter ZoneId=${zone.id} --parameter ZoneNameServers=${zone.nameServers.join(",")}`,
    );
  }
  const problem = await delegationProblem(
    contextOf(deps, dns),
    { ZoneName: q.zone, WhereDnsLives: q.whereDnsLives, ConsoleHostname: consoleHostnameFor(q.zone) },
    zone,
    STACK_NAMES.address,
    q.polling === true ? null : SETUP_RETRY,
  );
  if (problem !== null) {
    if (q.whereDnsLives === "elsewhere" && q.polling !== true) {
      throw new Refusal(
        [
          problem,
          ...renderDnsHandoff({
            domain: q.zone,
            zoneId: zone.id,
            nameServers: zone.nameServers,
            ttlSeconds: DELEGATION_TTL_SECONDS,
            context: "pending",
          }),
        ].join("\n"),
      );
    }
    throw new Refusal(problem);
  }
  // A parent provider may not offer a short TTL (a registry, or a provider's minimum), so a longer one is told, not
  // waited on: the removal reads it again and says the wait it implies.
  const parentNsTtl = q.whereDnsLives === "elsewhere" ? await parentDelegationTtl(wanted, dns).catch(() => null) : null;
  if (deps.recordDnsCut !== undefined) {
    const prior = approvedZone ? deps.readDnsCut?.(wanted) : undefined;
    const recordedAt = new Date((deps.now ?? Date.now)()).toISOString();
    if (prior?.classification === "elsewhere" && approvedZone?.where === "elsewhere") {
      // The scoped session can measure the public TTL, but cannot rediscover the ancestor's Route 53 records.
      deps.recordDnsCut({ ...prior, observedTtl: parentNsTtl ?? prior.observedTtl, recordedAt });
    } else {
      const { cut } = await readAccountZoneCut(deps.aws, wanted, {
        ownZoneId: q.whereDnsLives === "elsewhere" ? q.zoneId : undefined,
        approvedZone,
      });
      if (cut.classification !== "unread") {
        deps.recordDnsCut(
          dnsCutEvidenceOf(cut, {
            observedTtl: parentNsTtl ?? cut.observedTtl ?? DELEGATION_TTL_SECONDS,
            recordedAt,
          }),
        );
      }
    }
  }
  return {
    nameServers: zone.nameServers,
    ...(parentNsTtl !== null && parentNsTtl > DELEGATION_TTL_SECONDS ? { parentNsTtl } : {}),
  };
}

export { resolveClosestPublicZoneCut };

export interface PreflightDnsRow {
  readonly id: "PARENT_ZONE" | "DNS_ANSWER_CONFLICT";
  readonly status: "ok" | "posture" | "refuse" | "unread";
  readonly sentence: string;
  readonly command?: string;
}

export function preflightDnsOpts(
  answers: { readonly zone: string; readonly whereDnsLives: WhereDnsLives },
  typed: Readonly<Record<string, string>> | undefined,
  journalDir?: string,
) {
  const hostedZoneId = typed?.ExistingZoneId ?? typed?.ZoneId;
  const dns = journalDir === undefined ? null : dnsChangeJournal(journalDir);
  return {
    zone: answers.zone,
    whereDnsLives: answers.whereDnsLives,
    ...(hostedZoneId === undefined ? {} : { hostedZoneId }),
    ...(dns === null ? {} : { recordDnsCut: dns.recordCut, readDnsCut: dns.readCut }),
  };
}

// The console and signing names a zone would hold: the zone's own name, or one under it.
function namesUnder(domain: string, zone: PublicZoneRead): string[] {
  const names = [consoleHostnameFor(normaliseName(domain)), signingHostnameFor(normaliseName(domain))];
  return names.filter((n) => n === zone.name || n.endsWith(`.${zone.name}`));
}

/** The private zones that could answer for the console or the signing name in a network that uses them. */
export function zonesShadowing(domain: string, zones: readonly PublicZoneRead[]): PublicZoneRead[] {
  return zones.filter((z) => z.privateZone && namesUnder(domain, z).length > 0);
}

/** Each zone with the names it covers. No record of a private zone is read, so what it answers is not claimed. */
export function shadowZoneAdvice(domain: string, zones: readonly PublicZoneRead[]): SetupAdvice {
  const covered = zones.map((z) => `${z.name} (${z.id}) covers ${namesUnder(domain, z).join(" and ")}`);
  const named = zones.map((z) => `${z.name} (${z.id})`).join(", ");
  return {
    brief: `Private DNS may hide the console's names: ${named}.`,
    short: `Private DNS may hide the console's names (${zones.length} ${zones.length === 1 ? "zone" : "zones"}).`,
    sentence: `Private Route 53 zones may hide the console's public names: ${covered.join("; ")}. Their records were not read. In a VPC or office network that resolves through one of them, a name it covers and has no record for does not open, while setup's public checks pass. After setup, look up each covered name from such a network. If it does not answer with the public load balancer, add an alias of that load balancer for that name to the zone that covers it, or correct the record there.`,
  };
}

export function buildParentZoneRows(input: {
  readonly parentZoneHere: boolean | null;
  readonly dnsCut?: ClosestPublicZoneCut | null | undefined;
  readonly dnsAnswer?: DnsAnswerExpectation | null | undefined;
  readonly dnsAnswerConflict?: { readonly sentence: string; readonly command?: string } | null | undefined;
}): PreflightDnsRow[] {
  const rows: PreflightDnsRow[] = [];
  if (input.dnsCut?.classification === "unread") {
    rows.push({
      id: "PARENT_ZONE",
      status: "unread",
      sentence: `Where the parent zone is could not be read (${input.dnsCut.why}).`,
    });
  } else if (input.parentZoneHere === true) {
    rows.push({
      id: "PARENT_ZONE",
      status: "ok",
      sentence:
        input.dnsCut?.classification === "route53"
          ? `The closest public zone cut (${input.dnsCut.zoneName}, ${input.dnsCut.zoneId}) is in this account's Route 53.`
          : "The parent zone is in this account's Route 53.",
    });
  } else if (input.parentZoneHere === false) {
    rows.push({
      id: "PARENT_ZONE",
      status: "posture",
      sentence:
        input.dnsCut?.classification === "elsewhere" &&
        input.dnsCut.delegationState === "delegated-elsewhere" &&
        input.dnsCut.parentZone !== null
          ? `Route 53 zone ${input.dnsCut.parentZone.name} (${input.dnsCut.parentZone.id}) delegates ${input.dnsCut.cutZone} outside this account: A02 assigns four NS records for your external DNS provider, and A09 verifies public delegation.`
          : "The parent zone is not in this account: A02 assigns four NS records for your external DNS provider, and A09 verifies public delegation.",
    });
  } else {
    rows.push({
      id: "PARENT_ZONE",
      status: "unread",
      sentence: "Where the parent zone is could not be read (route53:ListHostedZones did not answer).",
    });
  }
  const conflict =
    input.dnsAnswerConflict ??
    (input.dnsCut && input.dnsAnswer
      ? (() => {
          const checked = checkDnsAnswerConflict(input.dnsCut, input.dnsAnswer);
          return checked.status === "conflict" ? { sentence: checked.sentence, command: checked.command } : null;
        })()
      : null);
  if (conflict) {
    rows.push({
      id: raiseSetupRefusal("DNS_ANSWER_CONFLICT", "PREFLIGHT"),
      status: "refuse",
      sentence: conflict.sentence,
      ...(conflict.command === undefined ? {} : { command: conflict.command }),
    });
  }
  return rows;
}

function approvedDnsZone(
  domain: string,
  outputs: Readonly<Record<string, string | undefined>>,
  consoleHostname: string | undefined,
): ApprovedDnsZone | null {
  const id = outputs.ApprovedPublicZoneId;
  // Older or unbound bases can still use the account-wide read under their original permissions.
  if (!id) return null;
  const wanted = normaliseName(domain);
  const created = outputs.CreatedPublicZoneId;
  const existing = outputs.ExistingPublicZoneId;
  const bound = created
    ? !existing && id === created && outputs.PublicZoneName === wanted
    : !outputs.PublicZoneName && id === existing;
  if (!/^Z[A-Z0-9]+$/.test(id) || !bound || consoleHostname !== consoleHostnameFor(wanted))
    throw new Refusal(`Could not verify the Route 53 zone A02 approved for ${wanted} on ${STACK_NAMES.base}.`);
  return { id, where: created ? "elsewhere" : "route53-here" };
}

async function readApprovedDnsZone(aws: AwsCaller, domain: string): Promise<ApprovedDnsZone | null> {
  const base = await readExecutedStack(aws as ReadOnlyAws, STACK_NAMES.base);
  return base ? approvedDnsZone(domain, base.outputs, base.parameters.ConsoleHostname) : null;
}

async function setupZoneCut(
  aws: AwsCaller,
  domain: string,
  opts: {
    readonly ownZoneId?: string | null | undefined;
    readonly resolveOwnZoneId?: (() => Promise<string | null>) | undefined;
    readonly approvedZone?: (() => Promise<ApprovedDnsZone | null>) | undefined;
  },
): Promise<{
  cut: ClosestPublicZoneCut;
  approvedZone: ApprovedDnsZone | null;
  privateZones?: readonly PublicZoneRead[] | undefined;
}> {
  let approvedZone: ApprovedDnsZone | null;
  try {
    approvedZone = (await opts.approvedZone?.()) ?? null;
  } catch (e) {
    const cut = resolveClosestPublicZoneCut(domain, { ok: false, why: failureOf(e) }, new Map());
    return { cut, approvedZone: null };
  }
  const { cut, privateZones } = await readAccountZoneCut(aws, domain, { ...opts, approvedZone });
  return { cut, approvedZone, privateZones };
}

export async function readParentZone(
  aws: AwsCaller,
  zone: string | undefined,
  opts?: { readonly ownZoneId?: string | null | undefined; readonly scopedInstaller?: boolean | undefined },
): Promise<boolean | null> {
  if (zone === undefined) return null;
  const { cut } = await setupZoneCut(aws, zone, {
    ownZoneId: opts?.ownZoneId,
    approvedZone: opts?.scopedInstaller ? () => readApprovedDnsZone(aws, zone) : undefined,
  });
  return cut.classification === "route53" ? true : cut.classification === "elsewhere" ? false : null;
}

export async function readPreflightDns(
  aws: AwsCaller,
  opts: {
    readonly zone?: string | undefined;
    readonly whereDnsLives?: DnsAnswerExpectation["whereDnsLives"] | undefined;
    readonly dnsLocation?: DnsAnswerExpectation["dnsLocation"] | undefined;
    readonly peopleRoles?: { readonly whereDnsLives?: DnsAnswerExpectation["whereDnsLives"] | undefined } | undefined;
    readonly hostedZoneId?: string | undefined;
    readonly ownCreatedZoneId?: string | null | undefined;
    readonly scopedInstaller?: boolean | undefined;
    readonly recordDnsCut?: ((evidence: DnsCutEvidence) => void) | undefined;
    readonly readDnsCut?: ((domain: string) => DnsCutEvidence | null) | undefined;
  },
  base?:
    | {
        readonly Outputs?:
          | readonly { readonly OutputKey?: string | undefined; readonly OutputValue?: string | undefined }[]
          | undefined;
        readonly Parameters?:
          | readonly { readonly ParameterKey?: string | undefined; readonly ParameterValue?: string | undefined }[]
          | undefined;
      }
    | boolean
    | string
    | null,
) {
  const baseStack = base && typeof base === "object" ? base : null;
  const outputs = Object.fromEntries((baseStack?.Outputs ?? []).map((o) => [o.OutputKey, o.OutputValue]));
  const consoleHostname = baseStack?.Parameters?.find((p) => p.ParameterKey === "ConsoleHostname")?.ParameterValue;
  const ownZoneId = opts.ownCreatedZoneId ?? outputs.CreatedPublicZoneId;
  const zone = opts.zone;
  const { cut, approvedZone, privateZones } =
    zone === undefined
      ? { cut: null, approvedZone: null, privateZones: undefined }
      : await setupZoneCut(aws, zone, {
          ownZoneId,
          approvedZone: opts.scopedInstaller
            ? async () => (baseStack ? approvedDnsZone(zone, outputs, consoleHostname) : readApprovedDnsZone(aws, zone))
            : undefined,
        });
  // The approval hashes the DNS row's wording. Reuse its administrator-read parent evidence when the approved
  // external DNS mode still holds. The installer only verifies the approved zone and does not read that ancestor.
  const prior =
    cut?.classification === "elsewhere" && approvedZone?.where === "elsewhere" ? opts.readDnsCut?.(cut.domain) : null;
  const dnsCut: ClosestPublicZoneCut | null =
    cut?.classification === "elsewhere" &&
    prior?.classification === "elsewhere" &&
    prior.delegationState === "delegated-elsewhere" &&
    prior.parentZoneId &&
    prior.parentZoneName
      ? {
          ...cut,
          cutZone: prior.cutZone,
          parentZone: { id: prior.parentZoneId, name: prior.parentZoneName },
          delegationState: prior.delegationState,
          nameServers: prior.nameServers,
          observedTtl: prior.observedTtl,
        }
      : cut;
  if (!approvedZone && dnsCut !== null && dnsCut.classification !== "unread" && opts.recordDnsCut !== undefined) {
    opts.recordDnsCut(dnsCutEvidenceOf(dnsCut));
  }
  const parentZoneHere =
    dnsCut === null
      ? null
      : dnsCut.classification === "route53"
        ? true
        : dnsCut.classification === "elsewhere"
          ? false
          : null;
  const whereAnswer = opts.whereDnsLives ?? opts.dnsLocation ?? opts.peopleRoles?.whereDnsLives;
  const dnsAnswer: DnsAnswerExpectation | null =
    whereAnswer !== undefined || opts.hostedZoneId !== undefined
      ? {
          ...(whereAnswer === undefined ? {} : { whereDnsLives: whereAnswer }),
          ...(opts.hostedZoneId === undefined ? {} : { hostedZoneId: opts.hostedZoneId }),
        }
      : null;
  const dnsAnswerConflict =
    dnsCut !== null && dnsAnswer !== null
      ? (() => {
          const checked = checkDnsAnswerConflict(dnsCut, dnsAnswer);
          return checked.status === "conflict" ? { sentence: checked.sentence, command: checked.command } : null;
        })()
      : null;
  const shadows = zone === undefined ? [] : zonesShadowing(zone, privateZones ?? []);
  return {
    parentZoneHere,
    ...(dnsCut === null ? {} : { dnsCut }),
    ...(dnsAnswer === null ? {} : { dnsAnswer }),
    ...(dnsAnswerConflict === null ? {} : { dnsAnswerConflict }),
    ...(zone === undefined || shadows.length === 0 ? {} : { privateZoneShadow: shadowZoneAdvice(zone, shadows) }),
  };
}

/** Read the account's public hosted zones and authoritative NS cuts, then resolve through `resolveClosestPublicZoneCut`. */
export async function readClosestPublicZoneCut(
  aws: AwsCaller,
  domain: string,
  opts?: {
    readonly ownZoneId?: string | null | undefined;
    readonly resolveOwnZoneId?: (() => Promise<string | null>) | undefined;
  },
): Promise<ClosestPublicZoneCut> {
  const { cut } = await readAccountZoneCut(aws, domain, opts);
  return cut;
}

export type PreApprovalDnsCheck =
  | { readonly ok: true; readonly cut: Exclude<ClosestPublicZoneCut, { classification: "unread" }> }
  | { readonly ok: false; readonly unread: true; readonly why: string }
  | {
      readonly ok: false;
      readonly unread: false;
      readonly code: "DNS_ANSWER_CONFLICT";
      readonly sentence: string;
      readonly command: string;
      readonly cut: Exclude<ClosestPublicZoneCut, { classification: "unread" }>;
    };

/** Compare the customer's DNS answers (`whereDnsLives`/`dnsLocation` and optional `hostedZoneId`) against the closest cut. */
export async function verifyDnsAnswersBeforeApproval(
  deps: Pick<AddressReadDeps, "aws">,
  q: { readonly zone: string } & DnsAnswerExpectation,
): Promise<PreApprovalDnsCheck> {
  const cut = await readClosestPublicZoneCut(deps.aws, q.zone, {
    resolveOwnZoneId: () => ownZoneId(deps),
  });
  const checked = checkDnsAnswerConflict(cut, q);
  if (checked.status === "unread") return { ok: false, unread: true, why: checked.cut.why };
  if (checked.status === "conflict") {
    return {
      ok: false,
      unread: false,
      code: raiseSetupRefusal("DNS_ANSWER_CONFLICT", "PREFLIGHT"),
      sentence: checked.sentence,
      command: checked.command,
      cut: checked.cut,
    };
  }
  return { ok: true, cut: checked.cut };
}

// Before approval: check customer DNS answers against the closest public zone cut (and any kept zone for the name).
// Returns the refusal sentence, or null when consistent or unread.
export async function keptZoneStop(
  deps: Pick<AddressReadDeps, "aws" | "scopedInstaller">,
  zone: string,
  opts?: DnsAnswerExpectation,
): Promise<string | null> {
  const where = opts?.whereDnsLives ?? opts?.dnsLocation ?? "elsewhere";
  const { cut } = await setupZoneCut(deps.aws, zone, {
    resolveOwnZoneId: () => ownZoneId(deps).catch(() => null),
    approvedZone: deps.scopedInstaller ? () => readApprovedDnsZone(deps.aws, zone) : undefined,
  });
  if (cut.classification === "unread") return null;
  if ((where === "elsewhere" || where === "external") && cut.classification === "route53") {
    const wanted = normaliseName(zone);
    if (cut.zoneName === wanted) {
      return keptZoneWords({
        zone,
        id: cut.matchingZoneIds.join(", "),
        site: registrableDomain(zone) ?? zone,
        setup: true,
      });
    }
  }
  const checked = checkDnsAnswerConflict(cut, { ...opts, whereDnsLives: where });
  return checked.status === "conflict" ? checked.sentence : null;
}

// The zone the install's address stack made for a domain served elsewhere: the stack's ZoneId output, and only
// when that stack was launched for a domain served elsewhere, so a zone it merely names is not taken for its own.
export async function ownZoneId(deps: Pick<AddressReadDeps, "aws">): Promise<string | null> {
  const base = await readExecutedStack(deps.aws as ReadOnlyAws, STACK_NAMES.base);
  const created = base?.outputs.CreatedPublicZoneId;
  if (created !== undefined && /^Z[A-Z0-9]+$/.test(created)) return created;
  const stack = await readExecutedStack(deps.aws as ReadOnlyAws, STACK_NAMES.address);
  if (stack === null || stack.parameters.WhereDnsLives !== "elsewhere") return null;
  const id = stack.outputs.ZoneId?.trim() ?? "";
  return id === "" ? null : id;
}
