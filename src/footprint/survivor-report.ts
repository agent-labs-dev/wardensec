import { z } from "zod";
import { isIamEntityAbsent } from "../install/aws.js";
import { AwsCallError, type AwsCaller, callAllPages } from "../install/aws-call.js";
import { STACK_NAMES } from "../install/contract.js";
import { FENCE_POLICY_LOGICAL_ID, fenceArn } from "../install/fence-policy.js";
import { type RemovalScope, removalArn } from "../install/removal-target.js";
import { readFenceAttachments } from "../install/retained-identity.js";
import { removalResources } from "../install/stack-removal.js";
import { redactString } from "../redact/log-text.js";
import { AUTHORITY_RETENTION_YEARS, retainedStorageCost, retainedStorageReference } from "./list-prices.js";
import { type InstallInventory, isAwsPlace } from "./record.js";
import { edgeLogsOfHub, type Survivor, survivorsOf } from "./survivors.js";
import type { ValidationRecord } from "./uninstall-plan.js";
import {
  AUTHORITY_ACCESS_AFTER_HUB,
  FINDINGS_ACCESS_AFTER_HUB,
  fenceAttachmentWords,
  validationRecordStays,
} from "./uninstall-words.js";

const DAY_MS = 86_400_000;
// Large installations can hold hundreds of thousands of versions. Use daily storage metrics for the plan
// and defer exhaustive lock checks to S3 Inventory when it would take thousands of requests at the terminal.
const INLINE_VERSIONS = 32;
const DateField = z.union([z.date(), z.iso.datetime({ offset: true })]).transform((date) => new Date(date).getTime());
const Version = z.object({
  Key: z.string().min(1),
  VersionId: z.string().min(1),
  Size: z.number().int().nonnegative(),
  StorageClass: z.string(),
  LastModified: DateField,
});
const Versions = z.object({
  Versions: z.array(Version).optional(),
  DeleteMarkers: z.array(z.object({ Key: z.string(), VersionId: z.string() })).optional(),
  IsTruncated: z.boolean(),
});
const Retention = z.object({ Retention: z.object({ RetainUntilDate: DateField }) });
const LegalHold = z.object({ LegalHold: z.object({ Status: z.enum(["ON", "OFF"]) }) });
const Events = z.object({
  StackEvents: z.array(
    z.object({
      StackId: z.string(),
      LogicalResourceId: z.string(),
      PhysicalResourceId: z.string().optional(),
      ResourceType: z.string(),
      ResourceStatus: z.string(),
      Timestamp: DateField,
    }),
  ),
});
const Buckets = z.object({ Buckets: z.array(z.object({ Name: z.string(), CreationDate: DateField })).optional() });
const Metrics = z.object({
  MetricDataResults: z.array(
    z.object({
      Id: z.string(),
      StatusCode: z.string(),
      Values: z.array(z.number().nonnegative()),
      Timestamps: z.array(DateField),
    }),
  ),
});

export const SURVIVOR_READS = [
  ["route53", "ListResourceRecordSets"],
  ["cloudformation", "DescribeStackEvents"],
  ["cloudformation", "ListStackResources"],
  ["cloudwatch", "GetMetricData"],
  ["iam", "GetRole"],
  ["iam", "GetPolicy"],
  ["iam", "ListEntitiesForPolicy"],
  ["s3", "ListBuckets"],
  ["s3", "ListObjectVersions"],
  ["s3", "GetObjectRetention"],
  ["s3", "GetObjectLegalHold"],
] as const;

function scopedBucket(s: Survivor, scope: RemovalScope): boolean {
  if (
    s.kind !== "AWS::S3::Bucket" ||
    !isAwsPlace(s.place) ||
    s.place.account !== scope.account ||
    s.place.region !== scope.region
  )
    return false;
  const suffix = `${scope.account}-${scope.install}`;
  return (
    (s.name === "StateBucket" && s.id === `wardensec-state-${suffix}`) ||
    (s.name === "AuthorityBucket" && new RegExp(`^wardensec-authority-${suffix}-g[0-9]{1,4}$`).test(s.id)) ||
    (s.name === "EdgeLogBucket" && s.id === `wardensec-edge-logs-${suffix}`)
  );
}

async function storageMetric(aws: AwsCaller, scope: RemovalScope, bucket: string, now: number) {
  const queries = [
    { Id: "size", metric: "BucketSizeBytes", storage: "StandardStorage" },
    { Id: "objects", metric: "NumberOfObjects", storage: "AllStorageTypes" },
  ].map(({ Id, metric, storage }) => ({
    Id,
    MetricStat: {
      Metric: {
        Namespace: "AWS/S3",
        MetricName: metric,
        Dimensions: [
          { Name: "BucketName", Value: bucket },
          { Name: "StorageType", Value: storage },
        ],
      },
      Period: DAY_MS / 1000,
      Stat: "Average",
    },
    ReturnData: true,
  }));
  try {
    const pages = await callAllPages(
      aws,
      "cloudwatch",
      "GetMetricData",
      {
        MetricDataQueries: queries,
        StartTime: new Date(now - 4 * DAY_MS),
        EndTime: new Date(now),
        ScanBy: "TimestampDescending",
      },
      Metrics,
      { region: scope.region, maxPages: 2 },
    );
    // Each page continues the same queries, newest first: join each query's points across the pages in order.
    const rows = pages
      .flatMap((p) => p.MetricDataResults)
      .reduce<z.infer<typeof Metrics>["MetricDataResults"]>((out, r) => {
        const seen = out.find((o) => o.Id === r.Id);
        if (seen === undefined) return [...out, r];
        return out.map((o) =>
          o === seen
            ? {
                ...o,
                StatusCode: o.StatusCode === "Complete" ? r.StatusCode : o.StatusCode,
                Values: [...o.Values, ...r.Values],
                Timestamps: [...o.Timestamps, ...r.Timestamps],
              }
            : o,
        );
      }, []);
    const points = (id: string) => {
      const row = rows.find((r) => r.Id === id && r.StatusCode === "Complete");
      return row && row.Timestamps.length === row.Values.length ? row : undefined;
    };
    const size = points("size");
    const objects = points("objects");
    const sizeAt = size?.Timestamps[0];
    const countAt = objects?.Timestamps[0];
    const priorAt = objects?.Timestamps[1];
    const count = objects?.Values[0];
    const prior = objects?.Values[1];
    return {
      bytes: size?.Values[0],
      sizeAt,
      count,
      countAt,
      growth:
        count !== undefined &&
        prior !== undefined &&
        countAt !== undefined &&
        priorAt !== undefined &&
        countAt - priorAt === DAY_MS
          ? count - prior
          : undefined,
    };
  } catch {
    return null;
  }
}

async function bucketFacts(aws: AwsCaller, scope: RemovalScope, s: Survivor, now: number): Promise<string[]> {
  const input = { Bucket: s.id, ExpectedBucketOwner: scope.account };
  const at = { region: scope.region, timeoutMs: 3500, singleAttempt: true };
  let listing: z.infer<typeof Versions> | undefined;
  try {
    // One page of INLINE_VERSIONS: a bucket with more refuses the listing (PageLimit) and is read from its metrics.
    [listing] = await callAllPages(aws, "s3", "ListObjectVersions", { ...input, MaxKeys: INLINE_VERSIONS }, Versions, {
      ...at,
      maxPages: 1,
    });
  } catch (e) {
    if (e instanceof AwsCallError && e.code === "NoSuchBucket") return ["Absent on direct S3 read."];
  }
  if (listing === undefined || listing.IsTruncated) {
    const daily = await storageMetric(aws, scope, s.id, now);
    return [
      ...(daily?.bytes === undefined || daily.sizeAt === undefined
        ? ["Stored bytes unread."]
        : [
            `${daily.bytes.toLocaleString("en-US")} S3 Standard bytes as of ${iso(daily.sizeAt)}. ${cost(daily.bytes)}.`,
          ]),
      ...(daily?.count === undefined || daily.countAt === undefined
        ? ["Version count unread."]
        : [
            `${daily.count.toLocaleString("en-US")} objects, versions, markers and multipart parts as of ${iso(daily.countAt)}.`,
          ]),
      ...(daily?.growth === undefined
        ? []
        : [`Net change in that daily count: ${daily.growth.toLocaleString("en-US")}.`]),
      ...(s.reason !== "object_lock" || s.name === "AuthorityBucket"
        ? []
        : ["Final lock deadline and legal holds unread. Check all versions in S3 Inventory with Object Lock fields."]),
    ];
  }
  const versions = listing.Versions ?? [];
  const bytes = versions.reduce((sum, row) => sum + row.Size, 0);
  const recent = versions.filter((r) => now - DAY_MS < r.LastModified && r.LastModified <= now).length;
  const facts = [
    `Read at ${iso(now)}: ${versions.length} object versions, ${listing.DeleteMarkers?.length ?? 0} delete markers, ${bytes.toLocaleString("en-US")} version bytes. ${recent} listed versions written in the past day.`,
    versions.every((r) => r.StorageClass === "STANDARD")
      ? `${cost(bytes)}.`
      : "Storage cost unread for these storage classes.",
  ];
  if (s.name === "AuthorityBucket" && versions.every((r) => r.StorageClass === "STANDARD")) {
    const estimate = retainedStorageCost(bytes, AUTHORITY_RETENTION_YEARS * 12);
    facts.push(
      `Estimated storage for these bytes over a full ${AUTHORITY_RETENTION_YEARS} years at that rate: ${estimate > 0 && estimate < 0.005 ? "under $0.01" : `$${estimate.toFixed(2)}`}.`,
    );
  }
  if (s.reason !== "object_lock" || s.name === "AuthorityBucket") return facts;
  let latest = 0;
  let held = 0;
  let unread = false;
  for (let i = 0; i < versions.length; i += 4) {
    const checks = await Promise.all(
      versions.slice(i, i + 4).map(async ({ Key, VersionId }) => {
        const object = { ...input, Key, VersionId };
        return await Promise.allSettled([
          aws.call("s3", "GetObjectRetention", object, Retention, at),
          aws.call("s3", "GetObjectLegalHold", object, LegalHold, at),
        ]);
      }),
    );
    for (const [retention, hold] of checks) {
      if (retention.status === "fulfilled") latest = Math.max(latest, retention.value.Retention.RetainUntilDate);
      else unread = true;
      if (hold.status === "fulfilled") held += Number(hold.value.LegalHold.Status === "ON");
      else if (!(hold.reason instanceof AwsCallError && hold.reason.code === "NoSuchObjectLockConfiguration"))
        unread = true;
    }
  }
  if (held > 0) facts.push(`${held} version${held === 1 ? "" : "s"} on legal hold.`);
  if (latest > 0) facts.push(`${unread ? "Latest verified" : "Latest"} version retention ends ${iso(latest)}.`);
  if (unread) facts.push("Some version retention or legal holds could not be read.");
  else if (latest === 0 && held === 0) facts.push("No protected object versions found.");
  return facts;
}

export const SURVIVORS_UNREAD = "Retained storage readback unread.";

const iso = (ms: number) => new Date(ms).toISOString();

function cost(bytes: number): string {
  const estimate = retainedStorageCost(bytes, 1);
  return `S3 Standard storage at the US East reference rate: ${estimate > 0 && estimate < 0.005 ? "under $0.01" : `$${estimate.toFixed(2)}`}/month`;
}

export interface RestorationReceipt {
  readonly hub: string;
  readonly privateDns: "verified" | "unread";
  readonly parentDelegation: "verified" | "unread";
  readonly nodeTraffic: "verified" | "unread";
}

const RESTORATION_PARTS = [
  ["privateDns", "private DNS"],
  ["parentDelegation", "parent delegation"],
  ["nodeTraffic", "node traffic"],
] as const;

export const NOT_CAPTURED_BEFORE_INSTALL =
  "Not captured before install, so not reported as restored: every other shared setting in your account.";

/** Restoration is claimed only for what the original hub receipt proves; the rest is said not to be known. */
export function restorationReadback(
  scope: RemovalScope,
  hub: string | null,
  receipt?: RestorationReceipt,
  verified?: readonly string[],
): string {
  if (hub !== null && removalArn(hub, STACK_NAMES.hub, scope) && verified?.length) return verified.join("\n");
  if (hub === null || !removalArn(hub, STACK_NAMES.hub, scope) || receipt?.hub !== hub)
    return `Shared traffic restoration receipt unavailable, so no shared setting is reported as restored. ${NOT_CAPTURED_BEFORE_INSTALL}`;
  const proved = RESTORATION_PARTS.filter(([k]) => receipt[k] === "verified").map(([, words]) => words);
  const unproved = RESTORATION_PARTS.filter(([k]) => receipt[k] !== "verified").map(([, words]) => words);
  return [
    `Restored, as the original hub receipt proves: ${proved.join(", ") || "none"}.`,
    ...(unproved.length === 0 ? [] : [`Not proved by that receipt: ${unproved.join(", ")}.`]),
    NOT_CAPTURED_BEFORE_INSTALL,
  ].join(" ");
}

/** The certificate-validation records still in a zone, said even when the rest of the readback is unread. */
export const retainedDnsLines = (validation: readonly ValidationRecord[]) =>
  validation.length > 0 ? ["Retained DNS records", ...validation.map(validationRecordStays)] : [];

/** Read retention evidence with the administrator's existing rights. These observations cannot authorize any write. */
export async function survivorReport(
  aws: AwsCaller,
  scope: RemovalScope,
  inventory: InstallInventory,
  hub: string | null,
  now: number,
  validation: readonly ValidationRecord[] = [],
  includeFence = true,
): Promise<string[]> {
  const retainedDns = retainedDnsLines(validation);
  const policyArn = fenceArn(scope);
  const fence =
    includeFence &&
    inventory.rows.some((r) => r.origin === `stack:${STACK_NAMES.base}` && r.name === FENCE_POLICY_LOGICAL_ID)
      ? await readFenceAttachments(aws, policyArn).catch(() => undefined)
      : null;
  const fenceLines =
    fence?.length === 0
      ? [`${policyArn} remains in this account with no attachments.`]
      : fence === null
        ? []
        : fenceAttachmentWords(fence ?? null, policyArn);
  const checkedHub = hub !== null && removalArn(hub, STACK_NAMES.hub, scope) ? hub : null;
  const { survivors } = survivorsOf(inventory, undefined, "default", edgeLogsOfHub(checkedHub, scope.install));
  const roles = survivors.filter((s) => s.reason === "service_linked_role" || s.reason === "ecr_service_linked_role");
  const buckets = new Map(survivors.filter((s) => scopedBucket(s, scope)).map((s) => [s.name, s]));
  if (checkedHub !== null) {
    const resources = await removalResources(aws, scope, checkedHub).catch(() => null);
    for (const name of ["StateBucket", "AuthorityBucket"]) {
      const rows = resources?.StackResourceSummaries?.filter((r) => r.LogicalResourceId === name);
      if (rows?.length !== 1 || rows[0]?.ResourceType !== "AWS::S3::Bucket") continue;
      const bucket = {
        name,
        id: rows[0].PhysicalResourceId ?? "",
        place: { account: scope.account, region: scope.region },
        kind: "AWS::S3::Bucket",
        reason: "object_lock",
        usd_month: null,
        quarantined: false,
      } as const;
      if (scopedBucket(bucket, scope)) buckets.set(name, bucket);
    }
  }
  if (buckets.size === 0 && roles.length === 0) return [...retainedDns, ...fenceLines];
  const events =
    checkedHub === null || buckets.size === 0
      ? []
      : await callAllPages(aws, "cloudformation", "DescribeStackEvents", { StackName: checkedHub }, Events, {
          region: scope.region,
          maxPages: 30,
        })
          .then((pages) => pages.flatMap((page) => page.StackEvents))
          .catch(() => []);
  const details = await Promise.all(
    [...buckets.values()].map(async (s) => {
      const created = events.filter(
        (e) =>
          e.StackId === checkedHub &&
          e.LogicalResourceId === s.name &&
          e.PhysicalResourceId === s.id &&
          e.ResourceType === "AWS::S3::Bucket" &&
          e.ResourceStatus === "CREATE_COMPLETE",
      );
      const listed = await callAllPages(
        aws,
        "s3",
        "ListBuckets",
        { Prefix: s.id, BucketRegion: scope.region },
        Buckets,
        { region: scope.region, maxPages: 2 },
      )
        .then((pages) => pages.flatMap((p) => p.Buckets ?? []).filter((b) => b.Name === s.id))
        .catch(() => []);
      const facts =
        s.reason === "object_lock"
          ? [
              created.length === 1 && created[0]
                ? `CloudFormation recorded creation at ${iso(created[0].Timestamp)}.`
                : "Original creation event unread.",
              listed.length === 1 && listed[0]
                ? `S3 listed timestamp ${iso(listed[0].CreationDate)} can change.`
                : "S3's listed timestamp can change.",
            ]
          : [];
      if (s.name === "StateBucket") {
        facts.push(
          retainedStorageReference("findings"),
          FINDINGS_ACCESS_AFTER_HUB,
          `After removal, as the designated reader, list versions in ${s.id} with \`aws s3api list-object-versions --bucket ${s.id} --expected-bucket-owner ${scope.account}\`. Look for findings/ keys under wardensec/${scope.install}/. Use s3api get-object with the exact key and version ID to read the retained, gzip-compressed JSON.`,
        );
      }
      return [`  ${s.id}`, ...[...facts, ...(await bucketFacts(aws, scope, s, now))].map((line) => `    ${line}`)];
    }),
  );
  const roleLines = await Promise.all(
    roles.map(async (s) => {
      const path = s.reason === "service_linked_role" ? "ecs.amazonaws.com" : "pullthroughcache.ecr.amazonaws.com";
      const arn = `arn:${scope.partition}:iam::${scope.account}:role/aws-service-role/${path}/${s.id}`;
      let status = "unread";
      try {
        const { Role } = await aws.call(
          "iam",
          "GetRole",
          { RoleName: s.id },
          z.object({ Role: z.object({ Arn: z.literal(arn) }) }),
          { region: scope.region },
        );
        if (Role.Arn === arn) status = "present";
      } catch (e) {
        if (isIamEntityAbsent(e)) status = "absent";
      }
      return `  ${s.id}: ${status} on direct IAM read.`;
    }),
  );
  return [
    ...retainedDns,
    ...fenceLines,
    ...(details.length === 0 ? [] : ["Retained storage readback", ...details.flat()]),
    ...(roleLines.length === 0 ? [] : ["Account service-linked roles", ...roleLines]),
  ];
}

const AuthorityRetention = z.object({
  Retention: z
    .object({
      Mode: z.enum(["COMPLIANCE", "GOVERNANCE"]),
      RetainUntilDate: DateField,
    })
    .optional(),
});
const s3Identity = z
  .string()
  .min(1)
  .refine((value) => Buffer.byteLength(value) <= 1024 && Buffer.from(value).toString() === value);
const s3VersionId = s3Identity.refine((value) => !/[\s\p{Cc}]/u.test(value));
const ListOwner = z.strictObject({ ID: z.string().min(1).optional(), DisplayName: z.string().optional() });
const AuthorityItem = z.strictObject({
  Key: s3Identity,
  VersionId: s3VersionId,
  IsLatest: z.boolean().optional(),
  LastModified: DateField.optional(),
  Owner: ListOwner.optional(),
});
const AuthorityVersion = AuthorityItem.extend({
  ETag: z.string().min(1).optional(),
  Size: z.number().int().nonnegative().optional(),
  StorageClass: z.string().min(1).optional(),
  ChecksumAlgorithm: z.array(z.string().min(1)).optional(),
  ChecksumType: z.string().min(1).optional(),
  RestoreStatus: z
    .strictObject({ IsRestoreInProgress: z.boolean().optional(), RestoreExpiryDate: DateField.optional() })
    .optional(),
});
const keyBefore = (left: string, right: string) => Buffer.compare(Buffer.from(left), Buffer.from(right)) < 0;
const listingIdentity = ({ Key, VersionId }: z.infer<typeof AuthorityItem>) => JSON.stringify([Key, VersionId]);
const AuthorityVersions = z
  .strictObject({
    IsTruncated: z.boolean(),
    Versions: z.array(AuthorityVersion).optional(),
    DeleteMarkers: z.array(AuthorityItem).optional(),
    NextKeyMarker: s3Identity.optional(),
    NextVersionIdMarker: s3VersionId.optional(),
    KeyMarker: z.union([s3Identity, z.literal("")]).optional(),
    VersionIdMarker: z.union([s3VersionId, z.literal("")]).optional(),
    Name: z.string().min(1).optional(),
    Prefix: z.literal("").optional(),
    Delimiter: z.literal("").optional(),
    MaxKeys: z.number().int().positive().max(1000).optional(),
    CommonPrefixes: z.tuple([]).optional(),
    RequestCharged: z.literal("requester").optional(),
  })
  .refine((page) => {
    const items = [...(page.Versions ?? []), ...(page.DeleteMarkers ?? [])];
    if (items.length > (page.MaxKeys ?? 1000) || new Set(items.map(listingIdentity)).size !== items.length)
      return false;
    if (!page.IsTruncated) return page.NextKeyMarker === undefined && page.NextVersionIdMarker === undefined;
    const nextKey = page.NextKeyMarker;
    return (
      nextKey !== undefined &&
      page.NextVersionIdMarker !== undefined &&
      items.every((item) => !keyBefore(nextKey, item.Key))
    );
  }, "invalid authority version listing page");

// Validate the untouched reply before the paginator intersects it with its generic cursor schema.
const AuthorityListingPage = z.unknown().transform((reply, ctx) => {
  const checked = AuthorityVersions.safeParse(reply);
  if (checked.success) return checked.data;
  ctx.addIssue({ code: "custom", message: "invalid authority version listing page" });
  return z.NEVER;
});

/** A plan reports the last retention date only for a complete, bounded read of all versions. */
export async function earlierBucketLock(
  aws: AwsCaller,
  account: string,
  bucket: string,
  region: string,
): Promise<string> {
  const input = { Bucket: bucket, ExpectedBucketOwner: account };
  const at = { region, timeoutMs: 3500, singleAttempt: true };
  const unknown = "lock end unknown";
  try {
    const [page] = await callAllPages(
      aws,
      "s3",
      "ListObjectVersions",
      { ...input, MaxKeys: INLINE_VERSIONS },
      AuthorityListingPage,
      { ...at, maxPages: 1 },
    );
    if (
      !page ||
      page.IsTruncated ||
      (page.Name !== undefined && page.Name !== bucket) ||
      page.KeyMarker ||
      page.VersionIdMarker ||
      !page.Versions?.length ||
      page.Versions.length > INLINE_VERSIONS
    )
      return unknown;
    let last = 0;
    let held = false;
    for (const { Key, VersionId } of page.Versions) {
      const object = { ...input, Key, VersionId };
      const { Retention } = await aws.call("s3", "GetObjectRetention", object, AuthorityRetention, at);
      if (!Retention || Retention.Mode !== "COMPLIANCE") return unknown;
      last = Math.max(last, Retention.RetainUntilDate);
      try {
        const hold = await aws.call("s3", "GetObjectLegalHold", object, LegalHold, at);
        if (hold.LegalHold.Status === "ON") held = true;
      } catch (error) {
        if (
          !(error instanceof AwsCallError && error.httpStatus === 404 && error.code === "NoSuchObjectLockConfiguration")
        )
          return unknown;
      }
    }
    return held
      ? `last version retention ends ${iso(last)}, but a legal hold has no end date`
      : `last version lock ends ${iso(last)}`;
  } catch {
    return unknown;
  }
}

const show = (text: string) => JSON.stringify(redactString(text)).replace(/[^ -~]/g, "?");

/** Reads the approved bucket after the exact hub deletion. Observations never authorize cleanup. */
export async function readRetainedAuthority(
  aws: AwsCaller,
  scope: RemovalScope,
  bucket: string,
  now: () => number,
): Promise<string[]> {
  const prefix = `wardensec-authority-${scope.account}-${scope.install}-g`;
  if (!bucket.startsWith(prefix) || !/^[0-9]{1,4}$/.test(bucket.slice(prefix.length)))
    return [
      "The kept signed-records bucket could not be verified. Run warden footprint --after-uninstall to check it.",
    ];
  const bucketInput = { Bucket: bucket, ExpectedBucketOwner: scope.account };
  const at = { region: scope.region };
  const listed = new Set<string>();
  const observedItems = new Set<string>();
  const cursors = new Set<string>();
  let keyMarker = "";
  let versionMarker = "";
  let pageRead = false;
  let versions: z.infer<typeof AuthorityVersion>[];
  try {
    versions = (
      await callAllPages(aws, "s3", "ListObjectVersions", bucketInput, AuthorityListingPage, {
        ...at,
        maxPages: Number.POSITIVE_INFINITY,
        onPage: (page) => {
          const items = [...(page.Versions ?? []), ...(page.DeleteMarkers ?? [])];
          const cursor = JSON.stringify([page.NextKeyMarker, page.NextVersionIdMarker]);
          if (
            (page.Name !== undefined && page.Name !== bucket) ||
            (page.KeyMarker ?? keyMarker) !== keyMarker ||
            (page.VersionIdMarker ?? versionMarker) !== versionMarker ||
            items.some((item) => keyBefore(item.Key, keyMarker) || observedItems.has(listingIdentity(item))) ||
            (page.NextKeyMarker !== undefined && keyBefore(page.NextKeyMarker, keyMarker)) ||
            (page.IsTruncated && cursors.has(cursor))
          )
            throw new Error("the signed-records listing page does not continue the approved bucket listing");
          pageRead = true;
          for (const item of items) observedItems.add(listingIdentity(item));
          for (const version of page.Versions ?? []) listed.add(listingIdentity(version));
          if (page.IsTruncated) cursors.add(cursor);
          keyMarker = page.NextKeyMarker ?? "";
          versionMarker = page.NextVersionIdMarker ?? "";
        },
      })
    ).flatMap((page) => page.Versions ?? []);
  } catch (error) {
    if (!pageRead && error instanceof AwsCallError && error.httpStatus === 404 && error.code === "NoSuchBucket")
      return [`${bucket} is absent on a direct S3 read.`];
    return [
      `${bucket}: The version listing is incomplete. Object versions read before it stopped: ${listed.size}. No version lock records were fully read.`,
      "Run warden footprint --after-uninstall to check their locks.",
    ];
  }
  const lines = [`${bucket} is kept.`, AUTHORITY_ACCESS_AFTER_HUB, retainedStorageReference("authority")];
  if (versions.length === 0) return [...lines, "S3 listed no kept object versions."];
  const facts: {
    version: z.infer<typeof AuthorityVersion>;
    retention: NonNullable<z.infer<typeof AuthorityRetention>["Retention"]> | null | "none";
    hold: "ON" | "OFF" | null;
  }[] = [];
  for (let offset = 0; offset < versions.length; offset += 4) {
    const batch = await Promise.all(
      versions.slice(offset, offset + 4).map(async (version) => {
        const input = { ...bucketInput, Key: version.Key, VersionId: version.VersionId };
        // S3's "no object lock configuration" answer is a complete answer for a version with no lock
        // (the write-once genesis claim is such a version), not an unread one.
        const noLock = (error: unknown) =>
          error instanceof AwsCallError && error.httpStatus === 404 && error.code === "NoSuchObjectLockConfiguration";
        const [retention, hold] = await Promise.all([
          aws.call("s3", "GetObjectRetention", input, AuthorityRetention, at).then(
            (value) => value.Retention ?? null,
            (error: unknown) => (noLock(error) ? ("none" as const) : null),
          ),
          aws.call("s3", "GetObjectLegalHold", input, LegalHold, at).then(
            ({ LegalHold }) => LegalHold.Status,
            (error: unknown) => (noLock(error) ? ("OFF" as const) : null),
          ),
        ]);
        return { version, retention, hold };
      }),
    );
    facts.push(...batch);
  }
  const checkedAt = now();
  let earliest = Number.POSITIVE_INFINITY;
  let latest = 0;
  let locked = 0;
  let held = 0;
  let unread = 0;
  for (const { version, retention, hold } of facts) {
    // The object key is user-supplied. The version ID comes from S3 and identifies the precise version to recheck.
    const name = () => {
      const versionId = JSON.stringify(version.VersionId).replace(
        /[^ -~]/g,
        (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`,
      );
      return `Object ${show(version.Key)}, version ${versionId}`;
    };
    if (retention === null) lines.push(`${name()}: retention could not be read.`);
    else if (retention === "none" || retention.Mode !== "COMPLIANCE" || retention.RetainUntilDate <= checkedAt) {
      lines.push(`${name()} is not protected by an active compliance lock.`);
      if (hold === "ON") lines.push(`${name()} has a legal hold.`);
    } else {
      latest = Math.max(latest, retention.RetainUntilDate);
      if (hold !== null) {
        locked++;
        earliest = Math.min(earliest, retention.RetainUntilDate);
      }
    }
    if (hold === "ON") held++;
    if (hold === null) lines.push(`${name()}: legal hold could not be read.`);
    if (retention === null || hold === null) unread++;
  }
  lines.push(`${facts.length} object version${facts.length === 1 ? "" : "s"} listed. ${held} on legal hold.`);
  if (locked === facts.length)
    lines.push(`Object Lock protects all kept versions from deletion or changes until at least ${iso(earliest)}.`);
  if (latest > 0) {
    lines.push(`Latest verified compliance retention ends at ${iso(latest)}.`);
    if (held === 0 && unread === 0)
      lines.push("After retention ends, run `warden uninstall` to review what can be removed.");
  }
  if (unread > 0)
    lines.push(
      `${facts.length - unread} object versions read, ${locked} with an active compliance lock. ${unread} object versions could not be read completely.`,
      "Run warden footprint --after-uninstall to check any unread lock facts again.",
    );
  return lines;
}
