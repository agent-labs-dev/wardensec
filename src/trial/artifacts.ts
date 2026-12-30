import { type AuthorityTable, budgets, familyLimits, type Manifest, type Partition } from "./contract.js";
import { emitAuthorityTable, emitManifest } from "./manifest-schema.js";
import { assertTrialOperations, freeze, frozenOperations } from "./operations.js";

export const productionManifest: Manifest = freeze({
  version: 1,
  limits: budgets,
  familyLimits,
  operations: frozenOperations,
});

assertTrialOperations(productionManifest.operations);

// Exact signing rows. Region selection never synthesizes a host from worker input.
const commercial = [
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
// STS can reject a valid session when the account has not enabled one of these Regions.
export const optInRegions: readonly string[] = [
  "af-south-1",
  "ap-east-1",
  "ap-east-2",
  "ap-south-2",
  "ap-southeast-3",
  "ap-southeast-4",
  "ap-southeast-5",
  "ap-southeast-6",
  "ap-southeast-7",
  "ca-west-1",
  "eu-central-2",
  "eu-south-1",
  "eu-south-2",
  "il-central-1",
  "me-central-1",
  "me-south-1",
  "mx-central-1",
];
const regional: ReadonlyArray<readonly [Partition, readonly string[], string]> = [
  ["aws", commercial, "amazonaws.com"],
  ["aws-cn", ["cn-north-1", "cn-northwest-1"], "amazonaws.com.cn"],
  ["aws-us-gov", ["us-gov-east-1", "us-gov-west-1"], "amazonaws.com"],
];
export const productionAuthorities: AuthorityTable = freeze({
  version: 1,
  authorities: [
    ...regional.flatMap(([partition, regions, suffix]) =>
      regions.flatMap((region) =>
        ["elasticloadbalancing", "sts"].map((id) => ({
          id,
          partition,
          region,
          tlsName: `${id}.${region}.${suffix}`,
          port: 443 as const,
          signingRegion: region,
          signingService: id,
        })),
      ),
    ),
    {
      id: "cloudfront",
      partition: "aws",
      region: null,
      tlsName: "cloudfront.amazonaws.com",
      port: 443,
      signingRegion: "us-east-1",
      signingService: "cloudfront",
    },
    {
      id: "cloudfront",
      partition: "aws-cn",
      region: null,
      tlsName: "cloudfront.cn-northwest-1.amazonaws.com.cn",
      port: 443,
      signingRegion: "cn-northwest-1",
      signingService: "cloudfront",
    },
  ],
});

export function regionPartition(region: string) {
  return productionAuthorities.authorities.find((row) => row.id === "sts" && row.region === region)?.partition;
}

export function hasCloudFront(partition: Partition | undefined) {
  return productionAuthorities.authorities.some((row) => row.id === "cloudfront" && row.partition === partition);
}

export function productionArtifacts() {
  return { manifest: emitManifest(productionManifest), authorities: emitAuthorityTable(productionAuthorities) };
}
