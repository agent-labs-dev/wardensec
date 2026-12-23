import { z } from "zod";
import { isStrictAwsVersion } from "../../vulns/inventory.js";

// EKS version, add-on compatibility and upgrade-readiness projections.

export const VERSION_STATUSES = ["STANDARD_SUPPORT", "EXTENDED_SUPPORT", "UNSUPPORTED"] as const;
export type VersionStatus = (typeof VERSION_STATUSES)[number];
export const SUPPORT_TYPES = ["STANDARD", "EXTENDED"] as const;
export type SupportType = (typeof SUPPORT_TYPES)[number];
export const INSIGHT_STATUSES = ["PASSING", "WARNING", "ERROR", "UNKNOWN"] as const;
export type InsightStatusValue = (typeof INSIGHT_STATUSES)[number];
// The only insight category read: deprecated API use and add-on compatibility ahead of an upgrade.
export const INSIGHT_CATEGORY = "UPGRADE_READINESS";

// Describing is bounded: at most this many non-passing insights are described per cluster.
export const INSIGHT_DESCRIBE_MAX = 25;

function closed<T extends string>(list: readonly T[], v: unknown): T | null {
  return typeof v === "string" && (list as readonly string[]).includes(v) ? (v as T) : null;
}

export function awsVersionOrNull(v: unknown): string | null {
  return isStrictAwsVersion(v) ? v : null;
}

export function isoOrNull(v: unknown): string | null {
  return v instanceof Date && !Number.isNaN(v.getTime()) ? v.toISOString() : null;
}

function count(v: unknown): number | null {
  return typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 1_000_000_000 ? v : null;
}

// ---- DescribeClusterVersions ----

export const ClusterVersionsPage = z.looseObject({
  clusterVersions: z
    .array(
      z.looseObject({
        clusterVersion: z.string().optional(),
        defaultPlatformVersion: z.string().optional(),
        defaultVersion: z.boolean().optional(),
        versionStatus: z.string().optional(),
        releaseDate: z.unknown().optional(),
        endOfStandardSupportDate: z.unknown().optional(),
        endOfExtendedSupportDate: z.unknown().optional(),
      }),
    )
    .optional(),
  nextToken: z.string().optional(),
});
export type ClusterVersionsPage = z.infer<typeof ClusterVersionsPage>;

export interface EksClusterVersion {
  version: string;
  status: VersionStatus | null;
  default_platform_version: string | null;
  default: boolean;
  release_date: string | null;
  end_of_standard_support: string | null;
  end_of_extended_support: string | null;
}

// An entry whose version fails the grammar is refused (null) and counted by the caller.
export type ClusterVersionRaw = NonNullable<ClusterVersionsPage["clusterVersions"]>[number];

export function clusterVersionOf(raw: ClusterVersionRaw): EksClusterVersion | null {
  const version = awsVersionOrNull(raw.clusterVersion);
  if (version === null) return null;
  return {
    version,
    status: closed(VERSION_STATUSES, raw.versionStatus),
    default_platform_version: awsVersionOrNull(raw.defaultPlatformVersion),
    default: raw.defaultVersion === true,
    release_date: isoOrNull(raw.releaseDate),
    end_of_standard_support: isoOrNull(raw.endOfStandardSupportDate),
    end_of_extended_support: isoOrNull(raw.endOfExtendedSupportDate),
  };
}

export interface EksSupport {
  status: VersionStatus | null;
  support_type: SupportType | null;
  end_of_standard_support: string | null;
  end_of_extended_support: string | null;
  // The cluster is in its extended-support window AND its upgrade policy keeps it there (USD 0.60 an hour against
  // 0.10). null when either input was not read: an unread fact is never a "no".
  extended_support_billing: boolean | null;
}

export function supportOf(version: EksClusterVersion | undefined, supportType: SupportType | null): EksSupport {
  const status = version?.status ?? null;
  let billing: boolean | null = null;
  if (status === "STANDARD_SUPPORT" || status === "UNSUPPORTED") billing = false;
  else if (status === "EXTENDED_SUPPORT" && supportType !== null) billing = supportType === "EXTENDED";
  return {
    status,
    support_type: supportType,
    end_of_standard_support: version?.end_of_standard_support ?? null,
    end_of_extended_support: version?.end_of_extended_support ?? null,
    extended_support_billing: billing,
  };
}

// ---- DescribeAddonVersions ----

export const AddonVersionsPage = z.looseObject({
  addons: z
    .array(
      z.looseObject({
        addonName: z.string().optional(),
        addonVersions: z
          .array(
            z.looseObject({
              addonVersion: z.string().optional(),
              compatibilities: z
                .array(z.looseObject({ clusterVersion: z.string().optional(), defaultVersion: z.boolean().optional() }))
                .optional(),
            }),
          )
          .optional(),
      }),
    )
    .optional(),
  nextToken: z.string().optional(),
});
export type AddonVersionsPage = z.infer<typeof AddonVersionsPage>;

export interface EksAddonVersion {
  name: string;
  installed_version: string | null;
  // The installed version is listed as compatible with the cluster's Kubernetes version; null when not read.
  compatible: boolean | null;
  // The version AWS marks default for this Kubernetes version.
  default_version: string | null;
}

// The compatible versions of one add-on for one Kubernetes version, as pages carry them: version, and whether it is the
// default. Only entries whose compatibility names the cluster's version are kept.
export interface AddonCompat {
  version: string;
  default: boolean;
}

export function addonCompat(pages: readonly AddonVersionsPage[], addonName: string, k8sVersion: string): AddonCompat[] {
  const out: AddonCompat[] = [];
  for (const page of pages) {
    for (const a of page.addons ?? []) {
      if (a.addonName !== addonName) continue;
      for (const v of a.addonVersions ?? []) {
        const version = awsVersionOrNull(v.addonVersion);
        if (version === null) continue;
        const c = (v.compatibilities ?? []).find((x) => x.clusterVersion === k8sVersion);
        if (c !== undefined) out.push({ version, default: c.defaultVersion === true });
      }
    }
  }
  return out;
}

// ---- ListInsights / DescribeInsight ----

export const InsightsPage = z.looseObject({
  insights: z
    .array(
      z.looseObject({
        id: z.string().optional(),
        name: z.string().optional(),
        category: z.string().optional(),
        kubernetesVersion: z.string().optional(),
        insightStatus: z.looseObject({ status: z.string().optional() }).optional(),
      }),
    )
    .optional(),
  nextToken: z.string().optional(),
});
export type InsightsPage = z.infer<typeof InsightsPage>;

export const InsightOut = z.looseObject({
  insight: z
    .looseObject({
      id: z.string().optional(),
      insightStatus: z.looseObject({ status: z.string().optional() }).optional(),
      categorySpecificSummary: z
        .looseObject({
          deprecationDetails: z
            .array(
              z.looseObject({
                usage: z.string().optional(),
                replacedWith: z.string().optional(),
                stopServingVersion: z.string().optional(),
                startServingReplacementVersion: z.string().optional(),
                clientStats: z.array(z.looseObject({})).optional(),
              }),
            )
            .optional(),
          addonCompatibilityDetails: z
            .array(
              z.looseObject({
                name: z.string().optional(),
                compatibleVersions: z.array(z.string()).optional(),
              }),
            )
            .optional(),
        })
        .optional(),
    })
    .optional(),
});
export type InsightOut = z.infer<typeof InsightOut>;

export function insightIdOrNull(v: unknown): string | null {
  return typeof v === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v) ? v : null;
}

// A name AWS wrote for an insight ("Deprecated APIs removed in Kubernetes v1.32"): printable ASCII, bounded.
export function insightNameOrNull(v: unknown): string | null {
  if (typeof v !== "string" || v.length === 0 || v.length > 128) return null;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if (c < 0x20 || c > 0x7e) return null;
  }
  return v;
}

// A Kubernetes API path as the API server names a deprecated use ("/apis/policy/v1beta1/podsecuritypolicies"): an
// allowlisted character set, otherwise null. The audit is of API use, never of the objects.
export function apiPathOrNull(v: unknown): string | null {
  if (typeof v !== "string" || v.length === 0 || v.length > 200 || v.charCodeAt(0) !== 0x2f) return null;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    const ok =
      (c >= 0x30 && c <= 0x39) ||
      (c >= 0x41 && c <= 0x5a) ||
      (c >= 0x61 && c <= 0x7a) ||
      c === 0x2f ||
      c === 0x2e ||
      c === 0x2d ||
      c === 0x5f;
    if (!ok) return null;
  }
  return v;
}

export interface EksInsightEntry {
  id: string | null;
  name: string | null;
  kubernetes_version: string | null;
  status: InsightStatusValue | null;
}

export function insightEntryOf(raw: NonNullable<InsightsPage["insights"]>[number]): EksInsightEntry {
  return {
    id: insightIdOrNull(raw.id),
    name: insightNameOrNull(raw.name),
    kubernetes_version: awsVersionOrNull(raw.kubernetesVersion),
    status: closed(INSIGHT_STATUSES, raw.insightStatus?.status),
  };
}

export interface EksDeprecation {
  usage: string | null;
  replaced_with: string | null;
  stop_serving_version: string | null;
  start_serving_replacement_version: string | null;
  // How many distinct clients called it; their user agents are never kept.
  clients: number;
}

export interface EksAddonInsight {
  name: string | null;
  compatible_versions: string[];
}

export interface EksInsightDetail {
  id: string | null;
  status: InsightStatusValue | null;
  deprecations: EksDeprecation[];
  addons: EksAddonInsight[];
}

export function insightDetailOf(out: InsightOut): EksInsightDetail {
  const i = out.insight;
  const summary = i?.categorySpecificSummary;
  return {
    id: insightIdOrNull(i?.id),
    status: closed(INSIGHT_STATUSES, i?.insightStatus?.status),
    deprecations: (summary?.deprecationDetails ?? []).map((d) => ({
      usage: apiPathOrNull(d.usage),
      replaced_with: apiPathOrNull(d.replacedWith),
      stop_serving_version: awsVersionOrNull(d.stopServingVersion),
      start_serving_replacement_version: awsVersionOrNull(d.startServingReplacementVersion),
      clients: count(d.clientStats?.length) ?? 0,
    })),
    addons: (summary?.addonCompatibilityDetails ?? []).map((a) => ({
      name: typeof a.name === "string" && /^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/.test(a.name) ? a.name : null,
      compatible_versions: (a.compatibleVersions ?? []).flatMap((v) => {
        const ok = awsVersionOrNull(v);
        return ok === null ? [] : [ok];
      }),
    })),
  };
}

export interface EksInsights {
  // Listed in the UPGRADE_READINESS category.
  listed: number;
  passing: number;
  warning: number;
  error: number;
  unknown: number;
  described: number;
  // Deprecated API uses across the described insights.
  deprecated_api_uses: number;
  // The listing held more non-passing insights than INSIGHT_DESCRIBE_MAX.
  describe_capped: boolean;
}

export function emptyInsights(): EksInsights {
  return {
    listed: 0,
    passing: 0,
    warning: 0,
    error: 0,
    unknown: 0,
    described: 0,
    deprecated_api_uses: 0,
    describe_capped: false,
  };
}
