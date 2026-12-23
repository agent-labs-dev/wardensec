import { z } from "zod";
import { InstanceId, RunId, Sha256Hex } from "../model/primitives.js";
import { globToRegExp } from "./assets.js";
import { inCidr, isPrivateAddress, parseCidr, parseIp } from "./ipclass.js";

// Known good entries proposed from what a completed full scan read, for a person to review and sign: the identities
// that deploy (they made infrastructure-as-code calls) and the account's own outbound addresses (its Elastic IPs and
// NAT gateways). Deterministic and pure: the same read gives the same proposals in the same order, nothing is signed
// here, and nothing already on a list, private, Warden's own, failed, repeated or from elsewhere is proposed.

/** A call the scan read: one CloudTrail event, by the role its session was issued from. */
export interface ReadCall {
  /** CloudTrail's event id: the same event read twice (two trails, an overlap of windows) counts once. */
  readonly eventId: string;
  /** The issuing role's ARN as CloudTrail states it (sessionContext.sessionIssuer.arn, path included); null when the
   * caller was not an assumed-role session. Never rebuilt from a session ARN, which drops the role's path. */
  readonly issuerArn: string | null;
  /** The account the event was recorded in. */
  readonly account: string;
  /** The scan that read it. */
  readonly scanId: string;
  readonly eventSource: string;
  readonly eventName: string;
  readonly failed: boolean;
}

/** An outbound address the scan read, and where: an Elastic IP or a NAT gateway's address. */
export interface ReadEgress {
  readonly address: string;
  readonly via: "elastic_ip" | "nat_gateway";
  /** The account that owns the resource holding the address. */
  readonly account: string;
  /** The Elastic IP allocation or NAT gateway id: one resource supports an address once. */
  readonly resourceId: string;
  /** The scan that read it. */
  readonly scanId: string;
}

export interface FirstScanRead {
  /** The scan was a full scan and it completed; proposals come from nothing less. */
  readonly completedFull: boolean;
  /** That scan's id: reads from any other scan are not its evidence. */
  readonly scanId: string;
  /** The accounts Warden watches: a read from any other account is not this estate's. */
  readonly watched: readonly string[];
  /** The install's own deploy roles, as normalise/events.ts installDeployersOf names them (globs allowed). */
  readonly installRoles: readonly string[];
  readonly calls: readonly ReadCall[];
  readonly egress: readonly ReadEgress[];
}

/** The Known good lists as signed today. */
export interface KnownGoodNow {
  readonly deployer_principals: readonly string[];
  readonly org_egress_cidrs: readonly string[];
}

export type Proposal = z.infer<typeof DashboardProposals>["proposals"][number];

// The calls only a deployment makes: CloudFormation stacks and change sets.
const IAC_CALLS: ReadonlySet<string> = new Set([
  "cloudformation.amazonaws.com|CreateStack",
  "cloudformation.amazonaws.com|UpdateStack",
  "cloudformation.amazonaws.com|DeleteStack",
  "cloudformation.amazonaws.com|CreateChangeSet",
  "cloudformation.amazonaws.com|ExecuteChangeSet",
  "cloudformation.amazonaws.com|CreateStackSet",
  "cloudformation.amazonaws.com|UpdateStackSet",
]);
export const MIN_IAC_CALLS = 2;
export const MAX_ROLE_PROPOSALS = 10;
export const MAX_EGRESS_PROPOSALS = 20;

const ROLE = /^arn:aws[a-z-]*:iam::[0-9]{12}:role\/(?:[\w+=,.@-]+\/)*[\w+=,.@-]{1,64}$/;
// Warden's own roles are never proposed, whatever their case: IAM role names are not case-sensitive.
const OWN_ROLE = /:role\/(?:[\w+=,.@-]+\/)*wardensec-/i;

/** The issuing role's ARN when it is a role ARN; null for anything else. */
export function roleOf(issuerArn: string | null): string | null {
  return issuerArn !== null && ROLE.test(issuerArn) ? issuerArn : null;
}

function deployRoles(read: FirstScanRead, now: KnownGoodNow): Proposal[] {
  const listed = new Set(now.deployer_principals.map((p) => p.toLowerCase()));
  const watched = new Set(read.watched);
  const install = read.installRoles.map((p) => new RegExp(globToRegExp(p).source, "i"));
  const events = new Map<string, Set<string>>();
  for (const c of read.calls) {
    if (c.failed || c.scanId !== read.scanId || !watched.has(c.account)) continue;
    if (!IAC_CALLS.has(`${c.eventSource}|${c.eventName}`)) continue;
    const role = roleOf(c.issuerArn);
    if (role === null || OWN_ROLE.test(role) || install.some((re) => re.test(role))) continue;
    if (listed.has(role.toLowerCase())) continue;
    const seen = events.get(role) ?? new Set<string>();
    seen.add(c.eventId);
    events.set(role, seen);
  }
  return [...events.entries()]
    .map(([role, ids]) => [role, ids.size] as const)
    .filter(([, n]) => n >= MIN_IAC_CALLS)
    .sort(([a, x], [b, y]) => y - x || (a < b ? -1 : a > b ? 1 : 0))
    .slice(0, MAX_ROLE_PROPOSALS)
    .map(
      ([value, support]): Proposal => ({ list: "allowlists.deployer_principals", value, support, why: "iac_calls" }),
    );
}

function egressAddresses(read: FirstScanRead, now: KnownGoodNow): Proposal[] {
  const declared = now.org_egress_cidrs.flatMap((c) => parseCidr(c) ?? []);
  const watched = new Set(read.watched);
  const by = new Map<string, { resources: Set<string>; via: ReadEgress["via"] }>();
  for (const e of read.egress) {
    if (e.scanId !== read.scanId || !watched.has(e.account)) continue;
    const ip = parseIp(e.address);
    if (ip === null || !/^[0-9.]+$/.test(e.address) || isPrivateAddress(e.address)) continue;
    if (declared.some((c) => inCidr(ip, c))) continue;
    const range = `${e.address}/32`;
    const have = by.get(range) ?? { resources: new Set<string>(), via: e.via };
    have.resources.add(`${e.account}|${e.via}|${e.resourceId}`);
    // A NAT gateway's address is the one traffic leaves by: it names the source when both read it.
    if (e.via === "nat_gateway") have.via = "nat_gateway";
    by.set(range, have);
  }
  return [...by.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .slice(0, MAX_EGRESS_PROPOSALS)
    .map(
      ([value, { resources, via }]): Proposal => ({
        list: "network.org_egress_cidrs",
        value,
        support: resources.size,
        why: via,
      }),
    );
}

export const DashboardProposals = z.strictObject({
  v: z.literal(1),
  run_id: RunId,
  instance_id: InstanceId,
  generation: z.number().int().min(1).max(99),
  board_sha256: Sha256Hex,
  proposals: z
    .array(
      z.discriminatedUnion("list", [
        z.strictObject({
          list: z.literal("allowlists.deployer_principals"),
          value: z
            .string()
            .max(1024)
            .regex(ROLE)
            .refine((value) => !OWN_ROLE.test(value)),
          support: z.number().int().min(MIN_IAC_CALLS),
          why: z.literal("iac_calls"),
        }),
        z.strictObject({
          list: z.literal("network.org_egress_cidrs"),
          value: z
            .string()
            .regex(/^[0-9.]+\/32$/)
            .refine((value) => parseCidr(value) !== null && !isPrivateAddress(value.slice(0, -3))),
          support: z.number().int().positive(),
          why: z.enum(["elastic_ip", "nat_gateway"]),
        }),
      ]),
    )
    .max(MAX_ROLE_PROPOSALS + MAX_EGRESS_PROPOSALS)
    .refine((rows) => {
      const roles = rows.filter((r) => r.why === "iac_calls").length;
      return (
        roles <= MAX_ROLE_PROPOSALS &&
        rows.length - roles <= MAX_EGRESS_PROPOSALS &&
        new Set(rows.map((r) => r.value)).size === rows.length
      );
    }),
});

export type ProposalRead =
  | FirstScanRead
  | {
      readonly completedFull: true;
      readonly scanId: string;
      readonly proposals: readonly Proposal[];
    };

/** Recheck signed lists on display as they may have changed since the full scan. */
export function knownGoodProposals(read: ProposalRead, now: KnownGoodNow): readonly Proposal[] {
  if (!read.completedFull) return [];
  if ("proposals" in read) {
    const listed = new Set(now.deployer_principals.map((v) => v.toLowerCase()));
    const ranges = now.org_egress_cidrs.flatMap((v) => parseCidr(v) ?? []);
    return read.proposals.filter((row) => {
      if (row.why === "iac_calls") return !listed.has(row.value.toLowerCase());
      const address = parseIp(row.value.slice(0, -3));
      return address !== null && !ranges.some((r) => inCidr(address, r));
    });
  }
  return [...deployRoles(read, now), ...egressAddresses(read, now)];
}
