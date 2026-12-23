import type { PlanAct, WholePlan } from "./go-plan.js";
import type { ParameterSource } from "./sources.js";

// After approval, execution reads plan inputs from the approval record, not from the live estate.
// The reads that remain are listed once here, each with the exact reason it is still needed.

export type ApprovedReadReason = "guard_before_write" | "readback_of_run_change" | "verify_at_point_of_use";

export interface ApprovedReadEntry {
  readonly op: string;
  readonly site: string;
  readonly reason: ApprovedReadReason;
  /** The most times one scoped continuation may make this read (the fixture audit checks it). */
  readonly max: number;
}

const HOSTING = "resolveHosting";
const ESTATE = "resolveEstate";
const ADDRESS = "resolveAddress";
const at = (op: string, sites: readonly string[], reason: ApprovedReadReason, max: number): ApprovedReadEntry[] =>
  sites.map((site) => ({ op, site, reason, max }));

/**
 * Every live read a resolver may still make after approval, per AWS operation (or named boundary read)
 * and resolver site, with its reason and its most calls in one resolution. The wrapper in resolve.ts
 * asserts each call against this list; the source-walking test keeps it complete over the resolver files.
 */
export const APPROVED_PLAN_READS: readonly ApprovedReadEntry[] = [
  { op: "eks:DescribeCluster", site: HOSTING, reason: "verify_at_point_of_use", max: 2 },
  { op: "eks:DescribeCluster", site: ESTATE, reason: "verify_at_point_of_use", max: 2 },
  { op: "eks:DescribeCluster", site: ADDRESS, reason: "guard_before_write", max: 3 },
  { op: "eks:DescribeCluster", site: "checkCluster", reason: "readback_of_run_change", max: 9 },
  ...at("eks:DescribeAddon", [HOSTING, ESTATE], "verify_at_point_of_use", 4),
  ...at("eks:DescribeNodegroup", [HOSTING, ESTATE], "verify_at_point_of_use", 4),
  ...at("eks:ListClusters", [ESTATE, ADDRESS], "verify_at_point_of_use", 16),
  ...at("ec2:DescribeSubnets", [HOSTING, ESTATE, ADDRESS], "verify_at_point_of_use", 32),
  ...at("ec2:DescribeVpcs", [HOSTING, ESTATE], "verify_at_point_of_use", 4),
  ...at("ec2:DescribeRouteTables", [HOSTING, ESTATE], "verify_at_point_of_use", 32),
  ...at("ec2:DescribeNatGateways", [HOSTING, ESTATE], "verify_at_point_of_use", 32),
  ...at("ec2:DescribeNetworkInterfaces", [HOSTING, ESTATE], "verify_at_point_of_use", 20),
  ...at("ec2:DescribeVpcEndpoints", [HOSTING, ESTATE], "verify_at_point_of_use", 32),
  ...at("ec2:DescribeSecurityGroups", [HOSTING, ESTATE], "verify_at_point_of_use", 32),
  ...at("ec2:DescribeRegions", [ESTATE], "verify_at_point_of_use", 4),
  ...at("ec2:DescribeInstances", [HOSTING, ESTATE], "verify_at_point_of_use", 200),
  ...at("ec2:GetEbsDefaultKmsKeyId", [HOSTING, ESTATE], "verify_at_point_of_use", 2),
  ...at("iam:GetOpenIDConnectProvider", [HOSTING, ESTATE], "verify_at_point_of_use", 4),
  ...at("iam:GetRole", [ESTATE], "verify_at_point_of_use", 16),
  ...at("organizations:DescribeOrganization", [ESTATE], "verify_at_point_of_use", 4),
  ...at("cloudtrail:DescribeTrails", [ESTATE], "verify_at_point_of_use", 4),
  ...at("cloudformation:DescribeStacks", [HOSTING, ESTATE, ADDRESS], "readback_of_run_change", 32),
  ...at("route53:ListHostedZonesByName", [ESTATE, ADDRESS], "guard_before_write", 16),
  ...at("address:facts", [ADDRESS], "guard_before_write", 8),
  ...at("address:delegation", [ADDRESS], "guard_before_write", 8),
  ...at("callback:positionZero", [HOSTING, ESTATE], "verify_at_point_of_use", 8),
  ...at("callback:instanceTags", [HOSTING, ESTATE], "verify_at_point_of_use", 8),
  ...at("callback:wardenGroups", [HOSTING, ESTATE], "verify_at_point_of_use", 8),
  ...at("callback:ebsDefaultKey", [HOSTING, ESTATE], "verify_at_point_of_use", 2),
  ...at("callback:enabledRegions", [ESTATE], "verify_at_point_of_use", 4),
  ...at("callback:servedVersions", [HOSTING, ESTATE], "verify_at_point_of_use", 4),
  ...at("callback:globalWatcherZones", [ESTATE], "verify_at_point_of_use", 2),
  ...at("callback:releaseVersions", [ESTATE], "verify_at_point_of_use", 2),
  ...at("defend:verifierSha256", [ESTATE], "verify_at_point_of_use", 4),
  ...at("defend:genesisSha256", [ESTATE], "verify_at_point_of_use", 4),
  ...at("defend:signerSha256", [ESTATE], "verify_at_point_of_use", 4),
  ...at("defend:signedVerifier", [ESTATE], "readback_of_run_change", 4),
];

/** The approved maximum for one operation at one site in a single resolution, or undefined when unlisted. */
export function approvedReadMax(op: string, site: string): number | undefined {
  return APPROVED_PLAN_READS.find((entry) => entry.op === op && entry.site === site)?.max;
}

export interface ApprovedReadGuard {
  readonly phase: { site: string };
  assert(op: string): void;
  /** The read door's (service, action) hook form of assert. */
  hook(service: string, action: string): void;
}

/** One resolution's guard: asserts each read against the list at the current site and counts it there. */
export function makeApprovedReadGuard(): ApprovedReadGuard {
  const phase = { site: "resolveHosting" };
  const counts = new Map<string, number>();
  const assert = (op: string): void => {
    assertApprovedReadAllowed(op, phase.site);
    const key = `${op} ${phase.site}`;
    const count = (counts.get(key) ?? 0) + 1;
    counts.set(key, count);
    const max = approvedReadMax(op, phase.site);
    if (max !== undefined && count > max)
      throw new Error(
        `post-approval read ${op} at ${phase.site} exceeds its approved maximum ${max} in one resolution`,
      );
  };
  return { phase, assert, hook: (service, action) => assert(`${service}:${action}`) };
}

/** Refuses a post-approval read the allow-list does not name, saying the operation and the site. */
export function assertApprovedReadAllowed(op: string, site: string): void {
  if (!APPROVED_PLAN_READS.some((entry) => entry.op === op && entry.site === site)) {
    throw new Error(
      `post-approval read ${op} at ${site} is not on the approved-read list; ` +
        "take the value from the approval record or add the read there with its reason",
    );
  }
}

/** The committed values of one approved act, keyed by the source each parameter is resolved from. */
export function recordedSources(
  act: Pick<PlanAct, "committed">,
  parameters: readonly { readonly name: string; readonly from: ParameterSource }[],
  skip: (value: string) => boolean = () => false,
): Map<ParameterSource, string> {
  const recorded = new Map<ParameterSource, string>();
  for (const { name, from } of parameters) {
    const value = act.committed[name];
    if (value !== undefined && !skip(value)) recorded.set(from, value);
  }
  return recorded;
}

/** Every plan-shown value the approval record carries, read back without a live call. */
export interface ApprovedPlanSnapshot {
  readonly account: string;
  readonly region: string;
  readonly watchScope: WholePlan["watch_scope"];
  readonly organizationId: string;
  readonly organizationIdentityId: string;
  readonly setupLicense: WholePlan["setup_license"];
  readonly committed: ReadonlyMap<string, Readonly<Record<string, string>>>;
}

export function approvedPlanSnapshot(plan: WholePlan): ApprovedPlanSnapshot {
  return {
    account: plan.account,
    region: plan.region,
    watchScope: plan.watch_scope,
    organizationId: plan.organization_id,
    organizationIdentityId: plan.organization_identity_id ?? plan.organization_id,
    setupLicense: plan.setup_license,
    committed: new Map(plan.acts.map((act) => [act.id, act.committed])),
  };
}
