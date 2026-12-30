import { globMatch } from "./glob.js";

// The Regions of the `aws` partition. The rules may not import the metric labels, so a test holds the two lists equal.
export const AWS_REGIONS: readonly string[] = [
  "af-south-1",
  "ap-east-1",
  "ap-east-2",
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "ap-south-1",
  "ap-south-2",
  "ap-southeast-1",
  "ap-southeast-2",
  "ap-southeast-3",
  "ap-southeast-4",
  "ap-southeast-5",
  "ap-southeast-6",
  "ap-southeast-7",
  "ca-central-1",
  "ca-west-1",
  "eu-central-1",
  "eu-central-2",
  "eu-north-1",
  "eu-south-1",
  "eu-south-2",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "il-central-1",
  "me-central-1",
  "me-south-1",
  "mx-central-1",
  "sa-east-1",
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
];

// Every partition AWS names, with its Regions.
const PARTITION_REGIONS: ReadonlyMap<string, readonly string[]> = new Map([
  ["aws", AWS_REGIONS],
  ["aws-cn", ["cn-north-1", "cn-northwest-1"]],
  ["aws-eusc", ["eusc-de-east-1"]],
  ["aws-iso", ["us-iso-east-1", "us-iso-west-1"]],
  ["aws-iso-b", ["us-isob-east-1", "us-isob-west-1"]],
  ["aws-iso-e", ["eu-isoe-west-1"]],
  ["aws-iso-f", ["us-isof-east-1", "us-isof-south-1"]],
  ["aws-us-gov", ["us-gov-east-1", "us-gov-west-1"]],
]);
export const PARTITIONS: readonly string[] = [...PARTITION_REGIONS.keys()];
const LISTED: ReadonlySet<string> = new Set([...PARTITION_REGIONS.values()].flat());

// Stands for the Regions of a partition that is not listed.
const UNNAMED = "\0";

// What a resource entry says of where it reaches: a partition and a Region, each spelled out or a pattern, absent for any.
export interface RegionEntry {
  partition?: string;
  region?: string;
}
export interface PartitionRegion {
  partition: string;
  region: string;
}

const spelledOut = (pattern: string | undefined): pattern is string => pattern !== undefined && !/[*?]/.test(pattern);
const matches = (pattern: string | undefined, name: string): boolean =>
  pattern === undefined || globMatch(pattern, name);

export function entryReaches(e: RegionEntry, at: PartitionRegion): boolean {
  return matches(e.partition, at.partition) && matches(e.region, at.region);
}

// The partition a Region is in; one that is newer than the lists is taken to be in `aws`.
export function placeOf(region: string): PartitionRegion {
  const partition = [...PARTITION_REGIONS].find(([, regions]) => regions.includes(region))?.[0] ?? "aws";
  return { partition, region };
}

// An account is in one partition, and AWS takes no ARN of another in its policies: an entry that spells one out names it.
// Where none does it is `aws`, or one that an entry reaches while it reaches nothing in `aws`.
function partitionsOf(entries: readonly RegionEntry[]): string[] {
  const named = entries.map((e) => e.partition).filter(spelledOut);
  if (named.length > 0) return [...new Set(named)];
  const reaches = (e: RegionEntry, partition: string): boolean =>
    PARTITION_REGIONS.get(partition)?.some((region) => entryReaches(e, { partition, region })) === true;
  const beyond = entries.filter((e) => !reaches(e, "aws"));
  return [...PARTITION_REGIONS.keys()].filter((p) => p === "aws" || beyond.some((e) => reaches(e, p)));
}

// The Regions the entries are compared in: those of their partition, and any one spelled out that is newer than the lists.
export function regionsToTry(entries: readonly RegionEntry[]): PartitionRegion[] {
  return partitionsOf(entries).flatMap((partition) => {
    const newer = entries
      .filter((e) => matches(e.partition, partition))
      .map((e) => e.region)
      .filter(spelledOut)
      .filter((region) => !LISTED.has(region));
    const regions = new Set([...(PARTITION_REGIONS.get(partition) ?? [UNNAMED]), ...newer]);
    return [...regions].map((region) => ({ partition, region }));
  });
}
