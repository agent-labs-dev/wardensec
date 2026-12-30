import type { Transport } from "../awslite/http.js";
import { jsonClient } from "../awslite/json.js";
import { num, opt, struct } from "../awslite/shape.js";
import type { Credentials } from "../awslite/sigv4.js";
import { clientOptions } from "../awslite/svc/service.js";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { readExecutedStack } from "../install/context.js";
import { STACK_NAMES } from "../install/contract.js";
import { DELEGATION_TTL_SECONDS } from "../install/dns-records.js";
import { hostedZone } from "../launch/address.js";
import { normaliseName } from "../launch/dns.js";
import { formatSetupRefusal, raiseSetupRefusal } from "./refusal.js";
import { laterAnswer } from "./zone-answer.js";

export const VPC_QUOTA_SERVICE_CODE = "vpc";
export const VPC_QUOTA_CODE = "L-F678F1CE";
export const DEFAULT_VPC_QUOTA = 5;

export interface NetworkQuotaRow {
  readonly id: "VPC_QUOTA" | "EIP_QUOTA" | "ECS_EIP_EXHAUSTED";
  readonly status: "ok" | "posture" | "refuse";
  readonly sentence: string;
  readonly command?: string;
}

export function buildNetworkQuotaRows(input: {
  readonly region: string;
  readonly ecs: boolean;
  readonly foundationVpc?: string | null | undefined;
  readonly defendLicensed?: boolean | undefined;
  readonly defendPresent?: boolean | undefined;
  readonly ecsNetworkPresent?: boolean | null | undefined;
  readonly vpcs: readonly { readonly id: string }[];
  readonly vpcQuota?: number | null | undefined;
  readonly eipsUsed: number;
  readonly regionalAmazonEips?: number | undefined;
  readonly eipQuota: number | null;
}): readonly [NetworkQuotaRow, NetworkQuotaRow] {
  const baseVpc = input.ecs && input.vpcs.some((vpc) => vpc.id === input.foundationVpc);
  const defend = input.ecs && input.defendLicensed === true;
  const defendVpcNeed = defend && input.defendPresent !== true ? 1 : 0;
  const vpcNeed = (input.ecs && !baseVpc ? 1 : 0) + defendVpcNeed;
  const vpcQuotaRead = input.vpcQuota !== undefined && input.vpcQuota !== null;
  const vpcQuota = input.vpcQuota ?? DEFAULT_VPC_QUOTA;
  const vpcFull = vpcNeed > 0 && input.vpcs.length + vpcNeed > vpcQuota;
  const vpcSteps =
    !baseVpc && defendVpcNeed > 0
      ? "A02 (wardensec-base) and A17 (wardensec-defend)"
      : !baseVpc
        ? "A02 (wardensec-base)"
        : "A17 (wardensec-defend)";
  const vpcCount = vpcQuotaRead
    ? `${input.vpcs.length} of ${vpcQuota} VPCs in ${input.region}.`
    : `${input.vpcs.length} VPCs in ${input.region}; AWS's default is ${DEFAULT_VPC_QUOTA} per region, and this account's own quota was not read.`;
  const vpcRefusal = vpcQuotaRead
    ? ` ${vpcSteps} cannot fit within the ${vpcQuota}-VPC regional quota: free a VPC or raise the quota first.`
    : ` At the default ${DEFAULT_VPC_QUOTA}-VPC quota, ${vpcSteps} would be refused: free a VPC or raise the quota first.`;
  const vpcRow: NetworkQuotaRow = {
    id: vpcFull ? raiseSetupRefusal("VPC_QUOTA", "PREFLIGHT") : "VPC_QUOTA",
    status: vpcFull ? "refuse" : "ok",
    sentence:
      baseVpc && defendVpcNeed === 0
        ? `The administrator base already owns VPC ${input.foundationVpc} in ${input.region}.`
        : input.ecs
          ? `${vpcCount} ${
              vpcNeed === 2
                ? "ECS hosting with Defend creates 2 VPCs (A02 wardensec-base and A17 wardensec-defend)."
                : !baseVpc
                  ? "ECS hosting creates one more for Warden alone at A02 (wardensec-base)."
                  : "Defend creates 1 more VPC at A17 (wardensec-defend)."
            }${vpcFull ? vpcRefusal : ""}`
          : vpcQuotaRead
            ? `${input.vpcs.length} of ${vpcQuota} VPCs in ${input.region}. This release creates no VPC, so it fits.`
            : `${input.vpcs.length} VPCs in ${input.region}. This release creates no VPC, so it fits; AWS's default is ${DEFAULT_VPC_QUOTA} per region, and this account's own quota was not read.`,
    command: "aws service-quotas get-service-quota --service-code vpc --quota-code L-F678F1CE",
  };
  const defendEipNeed = defend && input.defendPresent !== true ? 1 : 0;
  const eipNeedCount = (input.ecs && input.ecsNetworkPresent !== true ? 1 : 0) + defendEipNeed;
  const eipFull =
    input.ecs && input.eipQuota !== null && eipNeedCount > 0 && input.eipsUsed + eipNeedCount > input.eipQuota;
  const eipBlocked =
    eipFull &&
    ((input.ecsNetworkPresent === false &&
      (input.regionalAmazonEips ?? -1) + eipNeedCount > (input.eipQuota ?? Infinity)) ||
      (defend &&
        (input.regionalAmazonEips === undefined ||
          input.regionalAmazonEips + eipNeedCount > (input.eipQuota ?? Infinity))));
  const eipNeed = !input.ecs
    ? "This release needs none."
    : eipNeedCount === 2
      ? "ECS hosting with Defend needs 2 (A05e and A17)."
      : "ECS hosting needs one, for its NAT gateway.";
  const eipRow: NetworkQuotaRow = {
    id: eipBlocked ? raiseSetupRefusal("ECS_EIP_EXHAUSTED", "PREFLIGHT") : "EIP_QUOTA",
    status: eipBlocked ? "refuse" : eipFull ? "posture" : "ok",
    sentence: eipBlocked
      ? eipNeedCount === 2
        ? `${input.eipsUsed} of ${input.eipQuota} Elastic IP addresses in the regional quota are allocated. ECS hosting with Defend needs 2 (A05e and A17). Free an address or raise the quota before starting ECS setup.`
        : `All ${input.eipQuota} Elastic IP addresses in the regional quota are allocated. A05e needs one for Warden's NAT gateway. Free an address or raise the quota before starting ECS setup.`
      : input.eipQuota === null
        ? `${input.eipsUsed} Elastic IP addresses in use; the quota was not read. ${eipNeed}`
        : `${input.eipsUsed} of ${input.eipQuota} Elastic IP addresses in use. ${eipNeed}`,
  };
  return [vpcRow, eipRow];
}

const NS_COUNT = 4;
const ServiceQuotaReply = struct({
  Quota: opt(struct({ Value: opt(num()) })),
});

export interface DnsHandoffInput {
  readonly domain: string;
  readonly zoneId?: string | null | undefined;
  readonly nameServers: readonly string[] | null | undefined;
  readonly ttlSeconds?: number | undefined;
  readonly context?: "a02" | "wait" | "pending" | undefined;
  readonly pollSeconds?: number | undefined;
  readonly resumeCommand?: string | undefined;
  readonly readError?: string | undefined;
}

export interface DnsHandoffState {
  readonly domain: string;
  readonly zoneId?: string | undefined;
  readonly nameServers: readonly string[] | null;
  readonly ttlSeconds: number;
}

function validFourServers(servers: readonly string[] | null | undefined): string[] | null {
  if (!servers || servers.length !== NS_COUNT) return null;
  const cleaned = servers.map((s) => normaliseName(s));
  if (cleaned.some((s) => s === "") || new Set(cleaned).size !== NS_COUNT) return null;
  return cleaned;
}

export function renderDnsHandoff(input: DnsHandoffInput): string[] {
  const domain = normaliseName(input.domain);
  const ttl = input.ttlSeconds ?? DELEGATION_TTL_SECONDS;
  const zoneId = input.zoneId?.trim() || "";
  const servers = validFourServers(input.nameServers);
  const lines: string[] = [
    `Add these four NS records for ${domain} at the parent DNS provider with TTL ${ttl} seconds.`,
    ...(zoneId === "" ? [] : [`Hosted zone ID: ${zoneId}`]),
    ...(servers === null
      ? [
          `  (the name servers could not be read${input.readError ? `: ${input.readError}` : ""}; \`warden setup show --step A09\` prints them)`,
        ]
      : servers.map((ns) => `  ${domain}.  NS  ${ns}.`)),
    "Nothing else changes there: Warden's two names carry their own CAA records, so the parent domain's CAA records need no change.",
  ];
  if (input.context === "a02") {
    lines.push(
      "Setup continues the remaining steps now while DNS propagates. Delegation is verified before A10 creates the certificate.",
    );
  } else if (input.context === "wait" && input.pollSeconds !== undefined) {
    lines.push(
      `Warden holds no credential for that provider, so this is the one step it waits on. Polling public DNS every ${input.pollSeconds} seconds.`,
    );
  }
  if (input.resumeCommand) {
    lines.push("Then resume with:", input.resumeCommand);
  }
  return lines;
}

export interface A02DnsHandoffResult {
  readonly ok: boolean;
  readonly domain: string;
  readonly zoneId: string;
  readonly nameServers: readonly string[] | null;
  readonly lines: readonly string[];
  readonly error?: string;
}

export async function readA02DnsHandoff(opts: {
  readonly aws: AwsCaller;
  readonly domain: string;
  readonly zoneId: string;
  readonly ttlSeconds?: number;
}): Promise<A02DnsHandoffResult> {
  const ttl = opts.ttlSeconds ?? DELEGATION_TTL_SECONDS;
  try {
    const zone = await hostedZone(opts.aws, opts.zoneId);
    const servers = validFourServers(zone.nameServers);
    if (servers === null) {
      const error = `route53:GetHostedZone returned ${zone.nameServers.length} name servers instead of 4`;
      return {
        ok: false,
        domain: opts.domain,
        zoneId: opts.zoneId,
        nameServers: null,
        error,
        lines: renderDnsHandoff({
          domain: opts.domain,
          zoneId: opts.zoneId,
          nameServers: null,
          ttlSeconds: ttl,
          context: "a02",
          readError: error,
        }),
      };
    }
    return {
      ok: true,
      domain: opts.domain,
      zoneId: opts.zoneId,
      nameServers: servers,
      lines: renderDnsHandoff({
        domain: opts.domain,
        zoneId: opts.zoneId,
        nameServers: servers,
        ttlSeconds: ttl,
        context: "a02",
      }),
    };
  } catch (e) {
    const error = e instanceof AwsCallError ? `${e.service}:${e.action} (${e.code})` : "GetHostedZone failed";
    return {
      ok: false,
      domain: opts.domain,
      zoneId: opts.zoneId,
      nameServers: null,
      error,
      lines: renderDnsHandoff({
        domain: opts.domain,
        zoneId: opts.zoneId,
        nameServers: null,
        ttlSeconds: ttl,
        context: "a02",
        readError: error,
      }),
    };
  }
}

export async function resolveDelegationZoneId(readOnly: ReadOnlyAws): Promise<string> {
  const address = await readExecutedStack(readOnly, STACK_NAMES.address).catch(() => null);
  const fromAddress = address?.outputs.ZoneId?.trim() ?? "";
  if (fromAddress !== "") return fromAddress;
  const base = await readExecutedStack(readOnly, STACK_NAMES.base).catch(() => null);
  return base?.outputs.CreatedPublicZoneId?.trim() ?? "";
}

export interface DelegationWait {
  readonly zone: string;
  readonly zoneId?: string | undefined;
  readonly read: () => Promise<{ ok: true; parentNsTtl?: number } | { ok: false; why: string }>;
  readonly nameServers: () => Promise<readonly string[] | null>;
  readonly sleep: (ms: number) => Promise<void>;
  readonly now: () => number;
  readonly say: (lines: readonly string[]) => void;
  readonly pollMs: number;
  readonly waitMs: number;
}

/** Said when the parent keeps a longer NS TTL than setup asks for; the install goes on. */
export const parentTtlNote = (zone: string, ttl: number) =>
  `The parent DNS provider serves the NS records for ${zone} with a ${ttl}-second TTL: after they are removed at uninstall, resolvers can keep using this zone for that long.`;

const plainNotYetDelegated = (why: string): boolean =>
  why === "no answer yet" || /name servers (?:answer NXDOMAIN|have no NS records) for /.test(why);

export async function awaitDelegation(d: DelegationWait): Promise<boolean> {
  const started = d.now();
  let told = false;
  let last = "";
  for (;;) {
    const read = await d.read();
    if (read.ok) {
      d.say([
        told
          ? `Public DNS delegates ${d.zone} to these name servers. Going on.`
          : `Public DNS already delegates ${d.zone} to its Route 53 zone. Nothing to ask of anyone.`,
      ]);
      if (read.parentNsTtl !== undefined) d.say([parentTtlNote(d.zone, read.parentNsTtl)]);
      return true;
    }
    const first = !told;
    if (first) {
      told = true;
      const servers = await d.nameServers();
      d.say(
        renderDnsHandoff({
          domain: d.zone,
          zoneId: d.zoneId,
          nameServers: servers,
          ttlSeconds: DELEGATION_TTL_SECONDS,
          pollSeconds: Math.round(d.pollMs / 1000),
          context: "wait",
        }),
      );
    }
    if (first ? !plainNotYetDelegated(read.why) : read.why !== last) {
      d.say([`  still waiting: ${read.why}`]);
    }
    last = read.why;
    const left = d.waitMs - (d.now() - started);
    if (left <= 0) return false;
    await d.sleep(Math.min(d.pollMs, left));
  }
}

export async function runGoDelegation(opts: {
  readonly aws: AwsCaller;
  readonly readOnly: ReadOnlyAws;
  readonly zone: string;
  readonly whereDnsLives: "elsewhere" | "route53-here";
  readonly readDelegation: (zoneId: string) => Promise<{ ok: true; parentNsTtl?: number } | { ok: false; why: string }>;
  readonly say: (lines: readonly string[]) => void;
  readonly stderr: (text: string) => void;
  readonly sleep: (ms: number) => Promise<void>;
  readonly now: () => number;
  readonly pollMs: number;
  readonly defaultWaitMs: number;
  readonly deadlineMs: number | null;
  readonly resume: string;
  readonly onState?: (state: DnsHandoffState) => void;
}): Promise<boolean> {
  if (opts.whereDnsLives !== "elsewhere") {
    opts.say([`Route 53 in this account already serves ${opts.zone}, so there is nothing to delegate.`]);
    return true;
  }
  const zoneId = await resolveDelegationZoneId(opts.readOnly);
  if (zoneId === "") {
    opts.stderr(
      "A09: the hosted zone could not be read, so there are no name servers to print. Nothing was changed.\n",
    );
    return false;
  }
  let cachedServers: readonly string[] | null | undefined;
  const readServers = async () => {
    cachedServers ??= (await hostedZone(opts.aws, zoneId).catch(() => null))?.nameServers ?? null;
    opts.onState?.({ domain: opts.zone, zoneId, nameServers: cachedServers, ttlSeconds: DELEGATION_TTL_SECONDS });
    return cachedServers;
  };
  const waitMs =
    opts.deadlineMs === null
      ? opts.defaultWaitMs
      : Math.min(opts.defaultWaitMs, Math.max(0, opts.deadlineMs - opts.now()));
  const delegated = await awaitDelegation({
    zone: opts.zone,
    zoneId,
    read: () => opts.readDelegation(zoneId),
    nameServers: readServers,
    sleep: opts.sleep,
    now: opts.now,
    say: opts.say,
    pollMs: opts.pollMs,
    waitMs,
  });
  if (!delegated && (opts.deadlineMs === null || opts.now() < opts.deadlineMs)) {
    const servers = await readServers();
    const body = [
      `Could not verify the public delegation and its NS TTL for ${opts.zone}.`,
      ...renderDnsHandoff({
        domain: opts.zone,
        zoneId,
        nameServers: servers,
        ttlSeconds: DELEGATION_TTL_SECONDS,
        resumeCommand: opts.resume,
        context: "pending",
      }),
    ].join("\n");
    opts.stderr(
      formatSetupRefusal("DNS_DELEGATION_PENDING", "APPROVED", body, { prefix: "A09 stopped", newline: true }),
    );
  }
  return delegated;
}

export async function readRegionalVpcQuota(opts: {
  readonly region: string;
  readonly credentials: () => Credentials | Promise<Credentials>;
  readonly transport?: Transport | undefined;
  readonly deadlineMs?: number | undefined;
}): Promise<number | null> {
  try {
    const creds = await opts.credentials();
    const client = jsonClient({
      ...clientOptions("servicequotas", {
        region: opts.region,
        credentials: () => creds,
        ...(opts.transport === undefined ? {} : { transport: opts.transport }),
        ...(opts.deadlineMs === undefined ? {} : { deadlineMs: opts.deadlineMs }),
      }),
      version: "1.1",
      targetPrefix: "ServiceQuotasV20190624",
    });
    const reply = await client.call(
      "GetServiceQuota",
      { ServiceCode: VPC_QUOTA_SERVICE_CODE, QuotaCode: VPC_QUOTA_CODE },
      ServiceQuotaReply,
    );
    const value = reply.value.Quota?.Value;
    return typeof value === "number" && Number.isSafeInteger(value) && value > 0 ? value : null;
  } catch {
    return null;
  }
}

export function optionalVpcQuotaReader(opts: {
  readonly scopedInstaller: boolean;
  readonly offlineFakeSdk: boolean;
  readonly region: string;
  readonly credentials?: Credentials | undefined;
  readonly transport?: Transport | undefined;
}): { readonly readVpcQuota?: () => Promise<number | null> } {
  if (opts.scopedInstaller || opts.offlineFakeSdk || !opts.credentials) return {};
  const creds = opts.credentials;
  return {
    readVpcQuota: () =>
      readRegionalVpcQuota({
        region: opts.region,
        credentials: () => creds,
        ...(opts.transport === undefined ? {} : { transport: opts.transport }),
      }),
  };
}

export const DNS_ANSWER_KEYS = ["zone", "whereDnsLives", "domain", "dnsLocation", "hostedZoneId"] as const;
export type DnsAnswerKey = (typeof DNS_ANSWER_KEYS)[number];

export interface DnsAnswerValues {
  readonly zone?: unknown;
  readonly domain?: unknown;
  readonly whereDnsLives?: unknown;
  readonly dnsLocation?: unknown;
  readonly hostedZoneId?: unknown;
}

export interface BaseDnsBinding {
  readonly stackName: string;
  readonly domain?: string | undefined;
  readonly hostedZoneId?: string | undefined;
}

export type DnsAnswersMutationResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly code: "DNS_ANSWERS_LOCKED"; readonly lines: readonly string[] };

const normText = (v: unknown): string | undefined => (typeof v === "string" && v.trim() !== "" ? v.trim() : undefined);

/** Which DNS answers differ. Both sides are normalized already, so a zone's trailing dot is a difference here. */
export function changedDnsAnswerKeys(
  current: DnsAnswerValues | null | undefined,
  proposed: DnsAnswerValues,
): DnsAnswerKey[] {
  if (!current) return [];
  const changed: DnsAnswerKey[] = [];
  const curZone = normText(current.zone ?? current.domain);
  const nextZone = normText(proposed.zone ?? proposed.domain);
  if (curZone !== undefined && nextZone !== undefined && curZone.toLowerCase() !== nextZone.toLowerCase()) {
    changed.push(proposed.zone !== undefined ? "zone" : "domain");
  }
  const curWhere = normText(current.whereDnsLives ?? current.dnsLocation);
  const nextWhere = normText(proposed.whereDnsLives ?? proposed.dnsLocation);
  if (curWhere !== undefined && nextWhere !== undefined && curWhere !== nextWhere) {
    changed.push(proposed.whereDnsLives !== undefined ? "whereDnsLives" : "dnsLocation");
  }
  const curZoneId = normText(current.hostedZoneId);
  const nextZoneId = normText(proposed.hostedZoneId);
  if (nextZoneId !== undefined && curZoneId !== nextZoneId) {
    changed.push("hostedZoneId");
  }
  return changed;
}

export function extractProposedDnsAnswers(
  answers: Readonly<Record<string, unknown>>,
  sets: readonly { readonly key: string; readonly value: string }[],
): DnsAnswerValues {
  const out: Record<string, unknown> = {};
  for (const key of DNS_ANSWER_KEYS) {
    if (answers[key] !== undefined) out[key] = answers[key];
  }
  for (const { key, value } of sets) {
    if ((DNS_ANSWER_KEYS as readonly string[]).includes(key)) out[key] = laterAnswer(key, out[key], value);
  }
  if (typeof out.zone === "string") out.zone = normaliseName(out.zone);
  return out;
}

export function hasDnsAnswerChange(current: DnsAnswerValues | null | undefined, proposed: DnsAnswerValues): boolean {
  return changedDnsAnswerKeys(current, proposed).length > 0;
}

export function formatDnsAnswersLocked(
  changed: readonly string[],
  bound?: BaseDnsBinding | null,
  unreadWhy?: string,
): readonly string[] {
  const fields = changed.join(", ");
  if (unreadWhy) {
    return [
      formatSetupRefusal(
        "DNS_ANSWERS_LOCKED",
        "PREFLIGHT",
        `Cannot change DNS answers (${fields}): could not verify whether A02 (${STACK_NAMES.base}) has already bound DNS (${unreadWhy}).`,
      ),
      "Verify AWS read access for cloudformation:DescribeStacks, or keep the current DNS answers. Nothing was changed.",
    ];
  }
  const boundParts = [
    bound?.domain ? `domain ${bound.domain}` : "",
    bound?.hostedZoneId ? `hosted zone ${bound.hostedZoneId}` : "",
  ].filter(Boolean);
  const boundNote = boundParts.length > 0 ? ` (${boundParts.join(", ")})` : "";
  return [
    formatSetupRefusal(
      "DNS_ANSWERS_LOCKED",
      "PREFLIGHT",
      `Cannot change DNS answers (${fields}) after A02: ${STACK_NAMES.base} already bound the hosted zone and DNS records${boundNote}.`,
    ),
    "Continue with the bound DNS answers, or remove the pre-genesis install with `warden uninstall` and run setup again. Nothing was changed.",
  ];
}

export async function assertDnsAnswersMutableAfterA02(opts: {
  readonly aws: ReadOnlyAws;
  readonly region?: string | undefined;
  readonly current: DnsAnswerValues | null | undefined;
  readonly proposed: DnsAnswerValues;
}): Promise<DnsAnswersMutationResult> {
  const changed = changedDnsAnswerKeys(opts.current, opts.proposed);
  if (changed.length === 0) return { ok: true };
  let base: Awaited<ReturnType<typeof readExecutedStack>>;
  try {
    base = await readExecutedStack(opts.aws, STACK_NAMES.base, opts.region);
  } catch (e) {
    const why = e instanceof AwsCallError ? `${e.service}:${e.action} ${e.code}` : "stack state unreadable";
    return {
      ok: false,
      code: raiseSetupRefusal("DNS_ANSWERS_LOCKED", "PREFLIGHT"),
      lines: formatDnsAnswersLocked(changed, null, why),
    };
  }
  if (base === null || base.status === "DELETE_COMPLETE") return { ok: true };
  const domain =
    normText(base.parameters.PublicZoneName) ?? normText(base.parameters.ConsoleHostname)?.replace(/^console\./i, "");
  const hostedZoneId = normText(base.outputs.CreatedPublicZoneId) ?? normText(base.parameters.ExistingPublicZoneId);
  return {
    ok: false,
    code: raiseSetupRefusal("DNS_ANSWERS_LOCKED", "PREFLIGHT"),
    lines: formatDnsAnswersLocked(changed, { stackName: base.name, domain, hostedZoneId }),
  };
}

export async function verifyAnswersDnsBeforeWrite(
  aws: ReadOnlyAws,
  opts: {
    readonly sessionRegion: string;
    readonly current: Record<string, unknown> | undefined;
    readonly proposed: DnsAnswerValues;
    readonly stderr: (text: string) => void;
  },
): Promise<boolean> {
  const region = typeof opts.current?.region === "string" ? opts.current.region : opts.sessionRegion;
  const check = await assertDnsAnswersMutableAfterA02({
    aws,
    region,
    current: opts.current,
    proposed: opts.proposed,
  });
  if (check.ok) return true;
  opts.stderr(`${check.lines.join("\n")}\n`);
  return false;
}
