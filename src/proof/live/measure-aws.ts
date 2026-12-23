import { ListAnalyzersCommand } from "@aws-sdk/client-accessanalyzer";
import { DescribeTrailsCommand, GetTrailStatusCommand } from "@aws-sdk/client-cloudtrail";
import { DescribeRouteTablesCommand, type RouteTable } from "@aws-sdk/client-ec2";
import { DescribeClusterCommand, ListFargateProfilesCommand } from "@aws-sdk/client-eks";
import { SimulateCustomPolicyCommand } from "@aws-sdk/client-iam";
import { ListAccountsCommand } from "@aws-sdk/client-organizations";
import { GetObjectCommand, ListObjectsV2Command } from "@aws-sdk/client-s3";
import type { Transport } from "../../awslite/http.js";
import { bedrockClient } from "../../awslite/svc/bedrock.js";
import { clusterOfArn } from "../../install/kube/token.js";
import { GLOBAL_REGION } from "../../model/primitives.js";
import type { CanaryCluster, FargateFacts } from "../cluster/canary.js";
import type { SimDecision, Simulator } from "../simulate.js";
import type { EstateAccess } from "./estate.js";
import type { MeasurePorts, TrailLocation, TrailObject, TrailReads } from "./measure.js";

// The live adapters behind preflight's measurements (measure.ts MeasurePorts): every one is a read. Trail settings and
// S3 listings give sizes and times, never an object's contents; Bedrock, Access Analyzer, the policy simulator and
// the organisation's account list are asked what they can do; the run ledger and Defend's state are Warden's own
// records. A read that fails throws, and measure.ts turns that into a gate that is not held with the reason, never
// into a pass.

/** S3 listings are bounded: a day's trail files in one Region are far below this many pages of 1000 keys. */
const MAX_LIST_PAGES = 400;

export interface MeasureAwsOptions {
  /** The run ledger's newest green run of a profile (an ISO instant), or null if there is none. */
  readonly lastGreen: MeasurePorts["runs"]["lastGreen"];
  /** Whether Defend is on, from the folded authority ledger. */
  readonly defendOn: () => Promise<boolean>;
  /** The in-cluster identity for the canary, per cluster ARN (kube.ts). */
  readonly kube: (cluster: string) => CanaryCluster;
  readonly now?: () => Date;
  /** The transport awslite calls go through (Bedrock); the default is its own HTTPS. */
  readonly transport?: Transport;
}

const rank = (t: {
  isOrganizationTrail?: boolean | undefined;
  isMultiRegionTrail?: boolean | undefined;
  validation: boolean;
}): number =>
  (t.isOrganizationTrail === true ? 4 : 0) + (t.isMultiRegionTrail === true ? 2 : 0) + (t.validation ? 1 : 0);

/** The S3 region a bucket error names, when AWS says the bucket is elsewhere. */
function redirectRegion(e: unknown): string | null {
  const x = e as { Region?: unknown; $response?: { headers?: Record<string, string> } } | null;
  const h = x?.$response?.headers?.["x-amz-bucket-region"];
  if (typeof h === "string" && /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/.test(h)) return h;
  if (typeof x?.Region === "string" && /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/.test(x.Region)) return x.Region;
  return null;
}

/** A trail file's bytes, for a run anchored on the trail: the lister reads its proof-principal events (inventory-aws.ts). */
export interface TrailGet {
  get(bucket: string, key: string): Promise<Uint8Array>;
}

/** The measure's S3 listing over the hub's session, following one bucket-region answer. */
export function awsTrailReads(e: EstateAccess, orgId: string): TrailReads & TrailGet {
  const regionOf = new Map<string, string>();
  const list = async (
    bucket: string,
    prefix: string,
    delimiter: boolean,
  ): Promise<{ prefixes: string[]; objects: TrailObject[] }> => {
    let region = regionOf.get(bucket) ?? e.home_region;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const s3 = await e.sdk("s3", e.hub_account, region);
      const prefixes: string[] = [];
      const objects: TrailObject[] = [];
      let token: string | undefined;
      try {
        for (let page = 0; page < MAX_LIST_PAGES; page += 1) {
          const r = await s3.send(
            new ListObjectsV2Command({
              Bucket: bucket,
              Prefix: prefix,
              ...(delimiter ? { Delimiter: "/" } : {}),
              ...(token === undefined ? {} : { ContinuationToken: token }),
            }),
          );
          for (const p of r.CommonPrefixes ?? []) if (p.Prefix !== undefined) prefixes.push(p.Prefix);
          for (const o of r.Contents ?? []) {
            if (o.Key === undefined || o.Size === undefined || o.LastModified === undefined) continue;
            objects.push({ key: o.Key, size: o.Size, last_modified: o.LastModified.toISOString() });
          }
          if (r.IsTruncated !== true) {
            regionOf.set(bucket, region);
            return { prefixes, objects };
          }
          token = r.NextContinuationToken;
          if (token === undefined) throw new Error(`${bucket}: a truncated listing gave no next token`);
        }
        throw new Error(`${bucket}/${prefix}: more than ${MAX_LIST_PAGES} pages of keys`);
      } catch (err) {
        const again = attempt === 0 ? redirectRegion(err) : null;
        if (again === null || again === region) throw err;
        region = again;
      }
    }
    throw new Error(`${bucket}: no Region answered`);
  };
  return {
    async trail(account) {
      const ct = await e.sdk("cloudtrail", account, e.home_region);
      const out = await ct.send(new DescribeTrailsCommand({ includeShadowTrails: true }));
      const found = (out.trailList ?? []).flatMap((t) =>
        t.S3BucketName === undefined || t.Name === undefined
          ? []
          : [
              {
                t,
                name: t.Name,
                bucket: t.S3BucketName,
                prefix: t.S3KeyPrefix === undefined || t.S3KeyPrefix === "" ? null : t.S3KeyPrefix,
                validation: t.LogFileValidationEnabled === true,
              },
            ],
      );
      if (found.length === 0) return null;
      // A trail that is off delivers nothing, so it is never the one the Lake line is sized from.
      const live: typeof found = [];
      for (const f of found) {
        try {
          const s = await ct.send(new GetTrailStatusCommand({ Name: f.t.TrailARN ?? f.name }));
          if (s.IsLogging === false) continue;
        } catch {
          // An organisation trail's status is read in the management account only: its delivery is judged by size.
          if (f.t.IsOrganizationTrail !== true) continue;
        }
        live.push(f);
      }
      const best = [...live].sort(
        (a, b) =>
          rank({
            isOrganizationTrail: b.t.IsOrganizationTrail,
            isMultiRegionTrail: b.t.IsMultiRegionTrail,
            validation: b.validation,
          }) -
            rank({
              isOrganizationTrail: a.t.IsOrganizationTrail,
              isMultiRegionTrail: a.t.IsMultiRegionTrail,
              validation: a.validation,
            }) || a.name.localeCompare(b.name),
      )[0];
      if (best === undefined) return null;
      const loc: TrailLocation = {
        name: best.name,
        bucket: best.bucket,
        prefix: best.prefix,
        org_id: best.t.IsOrganizationTrail === true ? orgId : null,
        validation: best.validation,
      };
      return loc;
    },
    async get(bucket, key) {
      let region = regionOf.get(bucket) ?? e.home_region;
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const s3 = await e.sdk("s3", e.hub_account, region);
        try {
          const r = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
          if (r.Body === undefined) throw new Error(`${key} has no body`);
          regionOf.set(bucket, region);
          return await r.Body.transformToByteArray();
        } catch (err) {
          const again = attempt === 0 ? redirectRegion(err) : null;
          if (again === null || again === region) throw err;
          region = again;
        }
      }
      throw new Error(`${bucket}: no Region answered`);
    },
    async prefixes(bucket, prefix) {
      return (await list(bucket, prefix, true)).prefixes;
    },
    async objects(bucket, prefix) {
      return (await list(bucket, prefix, false)).objects;
    },
  };
}

/** IAM's policy simulator, one question per call, over the hub's session. */
function simulator(e: EstateAccess): Simulator {
  return async (i) => {
    const iam = await e.sdk("iam", e.hub_account, GLOBAL_REGION);
    const r = await iam.send(
      new SimulateCustomPolicyCommand({
        PolicyInputList: i.PolicyInputList,
        PermissionsBoundaryPolicyInputList: i.PermissionsBoundaryPolicyInputList,
        ActionNames: i.ActionNames,
        ResourceArns: i.ResourceArns,
        ContextEntries: i.ContextEntries.map((c) => ({
          ContextKeyName: c.ContextKeyName,
          ContextKeyType: c.ContextKeyType,
          ContextKeyValues: [...c.ContextKeyValues],
        })),
      }),
    );
    const d = r.EvaluationResults?.length === 1 ? r.EvaluationResults[0]?.EvalDecision : undefined;
    if (d !== "allowed" && d !== "explicitDeny" && d !== "implicitDeny")
      throw new Error("IAM's policy simulator gave no single decision");
    return d satisfies SimDecision;
  };
}

/** Whether a route table sends traffic to an internet gateway. */
const toInternet = (routes: readonly { GatewayId?: string | undefined }[] | undefined): boolean =>
  (routes ?? []).some((r) => r.GatewayId?.startsWith("igw-") === true);

/** The organisation's active accounts, counted from organizations:ListAccounts. */
export async function orgAccountCount(e: EstateAccess): Promise<number> {
  const orgs = await e.sdk("organizations", e.hub_account, GLOBAL_REGION);
  let n = 0;
  let token: string | undefined;
  do {
    const r = await orgs.send(new ListAccountsCommand(token === undefined ? {} : { NextToken: token }));
    n += (r.Accounts ?? []).filter((a) => a.Status === "ACTIVE").length;
    token = r.NextToken;
  } while (token !== undefined);
  return n;
}

/** The measure's ports over an estate access. */
export function awsMeasurePorts(e: EstateAccess, org_id: string, o: MeasureAwsOptions): MeasurePorts {
  const now = o.now ?? (() => new Date());
  return {
    now: () => now().toISOString(),
    trails: awsTrailReads(e, org_id),
    runs: { lastGreen: o.lastGreen },
    defend: { on: o.defendOn },
    bedrock: {
      async modelAccess(region, modelId) {
        const creds = await e.lite(e.hub_account);
        const b = bedrockClient({ region, credentials: () => creds, transport: o.transport });
        const a = await b.getFoundationModelAvailability(modelId);
        return (
          a.authorizationStatus === "AUTHORIZED" &&
          a.agreementAvailability === "AVAILABLE" &&
          a.entitlementAvailability === "AVAILABLE" &&
          a.regionAvailability === "AVAILABLE"
        );
      },
    },
    analyzer: {
      async available(account, region) {
        const aa = await e.sdk("accessanalyzer", account, region);
        await aa.send(new ListAnalyzersCommand({ maxResults: 1 }));
        return true;
      },
    },
    simulator: simulator(e),
    org: { accountCount: () => orgAccountCount(e) },
    clusters: {
      async facts(cluster): Promise<FargateFacts> {
        const c = clusterOfArn(cluster);
        const eks = await e.sdk("eks", c.account, c.region);
        const d = await eks.send(new DescribeClusterCommand({ name: c.name }));
        const subnets = d.cluster?.resourcesVpcConfig?.subnetIds ?? [];
        const vpc = d.cluster?.resourcesVpcConfig?.vpcId;
        const ec2 = await e.sdk("ec2", c.account, c.region);
        const tables = vpc === undefined ? [] : await routeTables(ec2, vpc);
        const main = tables.find((t) => t.Associations?.some((a) => a.Main === true));
        const privateSubnets = subnets.filter((s) => {
          const own = tables.find((t) => t.Associations?.some((a) => a.SubnetId === s));
          return !toInternet((own ?? main)?.Routes);
        });
        let fargateInRegion = true;
        try {
          await eks.send(new ListFargateProfilesCommand({ clusterName: c.name, maxResults: 1 }));
        } catch {
          // A Region without EKS Fargate answers this with an error: the pod then runs on a node only if the canary passes.
          fargateInRegion = false;
        }
        return { privateSubnets, fargateInRegion };
      },
      kube: o.kube,
    },
  };
}

async function routeTables(
  ec2: { send(c: DescribeRouteTablesCommand): Promise<{ RouteTables?: RouteTable[]; NextToken?: string }> },
  vpc: string,
): Promise<RouteTable[]> {
  const out: RouteTable[] = [];
  let token: string | undefined;
  do {
    const r = await ec2.send(
      new DescribeRouteTablesCommand({
        Filters: [{ Name: "vpc-id", Values: [vpc] }],
        ...(token === undefined ? {} : { NextToken: token }),
      }),
    );
    out.push(...(r.RouteTables ?? []));
    token = r.NextToken;
  } while (token !== undefined);
  return out;
}
