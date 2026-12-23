// The list prices every cost line reads: one table, held apart from src/setup so the deployed tree's footprint rows and
// the installer's cost card draw from the same figures without either tree reaching the other (src/setup/mode.test.ts).

import { LANE_FOOTPRINT_BUDGETS } from "../install/footprint-size.js";
import { VULN_PRICES } from "../vulns/prices.js";

import regionalSchedule from "./regional-prices.generated.json" with { type: "json" };

export const REGIONAL_RATE_DATE = regionalSchedule.generatedOn;
export const EMBEDDED_NODE_RATE_TYPE = regionalSchedule.embeddedNodeType;
const schedules: Readonly<Record<string, Readonly<Record<string, number | null>>>> = regionalSchedule.regions;
export const regionalRates = (region: string) => (Object.hasOwn(schedules, region) ? schedules[region] : undefined);
export const regionalPriceSource = (region: string): string =>
  `AWS list prices, ${region}, schedule generated ${REGIONAL_RATE_DATE}`;

export function requireFreshRegionalPrices(cut: Date): void {
  const age = cut.getTime() - Date.parse(REGIONAL_RATE_DATE);
  if (!Number.isFinite(age) || age > 45 * 86_400_000 || age <= -86_400_000) {
    throw new Error(
      "Refresh the regional price schedule with python3 tools/regional-prices.py before cutting a release.",
    );
  }
}

// The reference figures are the schedule's us-east-1 entry, so no second copy of a scheduled rate exists.
export function referenceRate(key: string): number {
  const rate = regionalRates("us-east-1")?.[key];
  if (typeof rate !== "number") throw new Error(`The regional price schedule has no us-east-1 ${key}.`);
  return rate;
}

/** The rates the schedule does not carry (the event lane's): read by hand from the same public list. */
export const LANE_PRICE_SOURCE = "AWS list prices, us-east-1, read 9 Oct 2026";

export const PRICES = {
  source: `${regionalPriceSource("us-east-1")}; other regions differ, and your bill is the measure`,
  hoursPerMonth: 730,
  // (V-048, V-050): the EKS control plane in standard and extended support, and Amazon Inspector per resource.
  ...VULN_PRICES,
  interfaceEndpointHourPerAz: referenceRate("interfaceEndpointHourPerAz"),
  albHour: referenceRate("albHour"),
  kmsKeyMonth: referenceRate("kmsKeyMonth"),
  secretMonth: referenceRate("secretMonth"),
  // A05's default dedicated node, one embedded node on demand, and its disks.
  nodeHour: referenceRate("nodeHour"),
  fargateVcpuHour: referenceRate("fargateVcpuHour"),
  fargateGibHour: referenceRate("fargateGibHour"),
  gp3GibMonth: referenceRate("gp3GibMonth"),
  logsPerGb: referenceRate("logsPerGb"),
  // The Footprint page's further lines (src/footprint/prices.ts), the same list, same region.
  natGatewayHour: referenceRate("natGatewayHour"),
  natGatewayPerGb: referenceRate("natGatewayPerGb"),
  publicIpv4Hour: referenceRate("publicIpv4Hour"),
  wafWebAclMonth: referenceRate("wafWebAclMonth"),
  wafRuleMonth: referenceRate("wafRuleMonth"),
  wafPerMillionRequests: Math.round(referenceRate("wafPerRequest") * 1e15) / 1e9,
  alarmMonth: referenceRate("alarmMonth"),
  customMetricMonth: referenceRate("customMetricMonth"),
  dashboardMonth: referenceRate("dashboardMonth"),
  hostedZoneMonth: referenceRate("hostedZoneMonth"),
  unusedAccessPrincipalMonth: referenceRate("unusedAccessPrincipalMonth"),
  // The event lane, priced per write event (B2; 10).
  eventBridgeCrossAccountPerMillion: 1,
  sqsPerMillionRequests: 0.4,
  s3PutPerThousand: 0.005,
  s3StandardGibMonth: 0.023,
  // the advisory fetch function's upper bound, a month of live fetches and its bucket's storage.
  advisoriesFetchMonthMax: 0.1,
} as const;

export const AUTHORITY_RETENTION_YEARS = 10;
export const S3_GIB = 1024 ** 3;

/** Storage only, assuming a fixed byte count and the current S3 Standard reference rate. */
export function retainedStorageCost(bytes: number, months: number): number {
  return (bytes / S3_GIB) * PRICES.s3StandardGibMonth * months;
}

export function retainedStorageReference(kind: "authority" | "findings", days?: number, compact = false): string {
  const monthly = `$${PRICES.s3StandardGibMonth.toFixed(3)} per GiB per month`;
  if (kind === "authority") {
    const years = AUTHORITY_RETENTION_YEARS;
    const cost = retainedStorageCost(S3_GIB, 12 * years);
    if (compact) return `Signed records: 1 GiB for ${years} years costs $${cost.toFixed(2)}.`;
    return `Signed records have a ${years}-year compliance lock. At ${monthly}, holding 1 GiB for ${years} years costs $${cost.toFixed(2)} in storage.`;
  }
  if (days === undefined)
    return `Findings have their own compliance retention period. S3 Standard storage costs ${monthly}.`;
  const cost = retainedStorageCost(S3_GIB, (12 * days) / 365);
  if (compact) return `Findings: 1 GiB for ${days} days costs about $${cost.toFixed(2)}.`;
  return `Findings have a ${days}-day compliance lock. At ${monthly}, holding 1 GiB for that period costs about $${cost.toFixed(2)} in storage.`;
}

export const RETAINED_STORAGE_BASIS =
  "US East S3 Standard reference rate. Prices can change. Requests, later writes and any storage beyond the lock are extra.";

export const shortInstallQuoteBasis = (region = "us-east-1"): string =>
  `${regionalPriceSource(region)}. Usage is extra.`;

export const QUOTE_BASIS = `${PRICES.hoursPerMonth} hours a month. Usage charges and discounts are separate`;
const quoteSizing = (size: string) =>
  `Reference sizing for one account with ${size} capacity, local trail monitoring and agents off`;
export const QUOTE_PROFILE = `${quoteSizing("standard")}. EKS uses the VPC's existing endpoints and EKS audit logging is on; on EKS the event lane runs in ${LANE_FOOTPRINT_BUDGETS.standard.memoryMib} MiB of memory on the existing node (${LANE_FOOTPRINT_BUDGETS.small.memoryMib} MiB at the small size), so it adds no node. ECS reuses its network endpoints`;

export const INSTALL_QUOTE_BASIS = `${QUOTE_PROFILE}. ${PRICES.source}. ${QUOTE_BASIS}.`;

/** The basis an install of this hosting is told: ECS hears nothing of EKS's endpoints or audit logging. */
export function installQuoteBasis(
  hosting?: "eks" | "ecs",
  installRegion?: string,
  ecsSize: "standard" | "small" = "standard",
): string {
  const topology = hosting === "ecs" ? `${quoteSizing(ecsSize)}. ECS reuses its network endpoints` : QUOTE_PROFILE;
  const source = installRegion === undefined ? PRICES.source : regionalPriceSource(installRegion);
  return `${topology}. ${source}. ${QUOTE_BASIS}.`;
}

export const MANAGEMENT_BILL_NOTE =
  "The bill was skipped in the management account because its billing view covers member accounts.";

export const LISTING_BASIS =
  "Resource sizes use this release's standard settings where the scan only read resource names";

export function inventorySubtotalIncomplete(note: string): boolean {
  return note.includes("Incomplete subtotal.");
}

export function inventoryPriceBasis(note: string): string {
  return note.startsWith("AWS list prices,") ? note : `${note} The scan did not record a price date.`;
}

// ---- What to enable in AWS ----
//
// The price of turning on an option that lets Warden read more, from the same list prices as every other line.

export const ENABLE_OPTION_IDS = [
  "inspector_ec2",
  "inspector_ecr",
  "inspector_lambda",
  "inspector_lambda_code",
  "ecr_basic",
  "ssm_dhmc",
  "pull_through",
  "sbom_export",
  "fetch_mode",
] as const;
export type EnableOptionId = (typeof ENABLE_OPTION_IDS)[number];

export interface EnablePrice {
  /** USD for the first scans (or the first month), or null where no figure can be stood behind. */
  readonly first: number | null;
  /** USD a month after that, or null where the volume is the estate's (pull-through storage). */
  readonly monthly: number | null;
  /** AWS makes no charge for this option. */
  readonly no_charge: boolean;
}

/** What `covers` resources cost under each option at list price. */
export function enablePrice(option: EnableOptionId, covers: number): EnablePrice {
  const n = Math.max(0, Math.trunc(Number.isFinite(covers) ? covers : 0));
  switch (option) {
    case "inspector_ec2":
      return {
        first: n * PRICES.inspectorEc2InstanceMonth,
        monthly: n * PRICES.inspectorEc2InstanceMonth,
        no_charge: false,
      };
    case "inspector_ecr":
      return {
        first: n * PRICES.inspectorEcrImageFirstScan,
        monthly: n * PRICES.inspectorEcrImageRescan,
        no_charge: false,
      };
    case "inspector_lambda":
      return {
        first: n * PRICES.inspectorLambdaFunctionMonth,
        monthly: n * PRICES.inspectorLambdaFunctionMonth,
        no_charge: false,
      };
    case "inspector_lambda_code":
      return {
        first: n * PRICES.inspectorLambdaCodeFunctionMonth,
        monthly: n * PRICES.inspectorLambdaCodeFunctionMonth,
        no_charge: false,
      };
    case "ecr_basic":
    case "ssm_dhmc":
      return { first: 0, monthly: 0, no_charge: true };
    case "pull_through":
      // Storage is priced by the gigabytes pulled through, which is the estate's; no total is stood behind.
      return { first: null, monthly: null, no_charge: false };
    case "sbom_export":
      // No charge for the export itself [verify]; the files are cents of storage in the install's own bucket.
      return { first: 0, monthly: 0, no_charge: true };
    case "fetch_mode":
      return { first: 0, monthly: PRICES.advisoriesFetchMonthMax, no_charge: false };
  }
}
