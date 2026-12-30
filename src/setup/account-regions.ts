import { z } from "zod";
import { AwsCallError } from "../install/aws-call.js";
import { GLOBAL_REGION } from "../model/primitives.js";
import type { SetupAws } from "./aws.js";

// The account's own answer about its Regions: which are enabled, and whether a Region it does not have exists at all.

const REGION = /^[a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}$/;
const Regions = z.object({
  Regions: z
    .array(
      z.object({
        RegionName: z.string().regex(REGION),
        OptInStatus: z.enum(["opt-in-not-required", "opted-in", "not-opted-in"]).optional(),
      }),
    )
    .min(1),
});

export type EnabledRegionsRead = { ok: true; regions: readonly string[] } | { ok: false; why: string };

export function enabledRegionsReader(aws: SetupAws): () => Promise<EnabledRegionsRead> {
  return async () => {
    try {
      const { Regions: regions } = await aws.call("ec2", "DescribeRegions", { AllRegions: false }, Regions);
      return {
        ok: true,
        regions: [
          ...new Set(regions.filter((r) => r.OptInStatus !== "not-opted-in").map(({ RegionName }) => RegionName)),
        ].sort(),
      };
    } catch (error) {
      return {
        ok: false,
        why:
          error instanceof AwsCallError
            ? `the call was refused (${error.code})`
            : "the account's regions read back malformed",
      };
    }
  };
}

/** The Regions every account has and none can turn off, so choosing one of them needs no read. */
export const ALWAYS_ENABLED_REGIONS: readonly string[] = [
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "ap-south-1",
  "ap-southeast-1",
  "ap-southeast-2",
  "ca-central-1",
  "eu-central-1",
  "eu-north-1",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "sa-east-1",
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
];

export type HomeRegionStanding = "enabled" | "not-enabled" | "unlisted" | "unread";

/**
 * Whether the account can work in `region`. `aws` must be a caller in us-east-1: a Region that does not exist has no
 * endpoint to ask, and one that is not enabled refuses the session. A failed or partial read claims nothing.
 */
export async function homeRegionStanding(aws: SetupAws, region: string): Promise<HomeRegionStanding> {
  try {
    const { Regions: regions } = await aws.call("ec2", "DescribeRegions", { AllRegions: true }, Regions);
    if (!regions.some((r) => r.RegionName === GLOBAL_REGION)) return "unread";
    const found = regions.find((r) => r.RegionName === region);
    if (found === undefined) return "unlisted";
    return found.OptInStatus === "not-opted-in" ? "not-enabled" : "enabled";
  } catch {
    return "unread";
  }
}
