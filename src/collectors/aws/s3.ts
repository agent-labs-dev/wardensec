import {
  GetBucketAclCommand,
  GetBucketLifecycleConfigurationCommand,
  GetBucketLocationCommand,
  GetBucketLoggingCommand,
  GetBucketOwnershipControlsCommand,
  GetBucketPolicyCommand,
  GetBucketPolicyStatusCommand,
  GetBucketVersioningCommand,
  GetPublicAccessBlockCommand,
  ListBucketsCommand,
  type S3Client,
} from "@aws-sdk/client-s3";
import { z } from "zod";
import { parseUnknown } from "../../json/parse.js";
import { ACCOUNT_PAB_STABLE_ID } from "../../model/evidence.js";
import {
  type AccountId,
  type ApiName,
  type IamAction,
  type JsonValue,
  type KeyedHash,
  Region,
  sha256Hex,
} from "../../model/primitives.js";
import { logId } from "../../obs/fields.js";
import { ReceiptBuilder } from "../receipt.js";
import { jsonReady, pageBytes, pageDigest, withoutMetadata } from "./json.js";
import {
  absorb,
  absorbSingle,
  callOnce,
  outsideAllowSet,
  type PageEnvelope,
  paginate,
  type RequestParams,
  rawPage,
  type SingleOutcome,
  type SingleSpec,
  unnamedDenial,
} from "./paginate.js";
import type { CollectorResult, PageSink, S3ControlReads, ScopeContext } from "./types.js";

export type { S3ControlReads } from "./types.js";

// s3 collector (catalog, M1 slice; placement "home": one scope per account at <REGION>).

export const LIST_BUCKETS_PAGE_SIZE = 1000;
export const S3_CONTROL_UNROUTED = "S3ControlUnrouted";
export const TRAIL_BUCKET_REGION_MISMATCH = "TrailBucketRegionMismatch";
export const TRAIL_BUCKET_REGION_UNCONFIGURED = "TrailBucketRegionUnconfigured";
// Why the detail scan left a listed bucket unread, on the listing's API in the receipt with how many buckets: the scan's
// own limit (buckets, calls or time), or a Region with no S3 route from here, as `RegionOutsideScope.<region>`.
export const DETAIL_BUDGET_EXHAUSTED = "DetailBudgetExhausted";
export const REGION_OUTSIDE_SCOPE = "RegionOutsideScope";
export const DETAIL_CONCURRENCY = 8;
export const DETAIL_WALL_MS = 4 * 60_000;
// A cell still reading at the step's deadline loses its whole receipt, so the scan starts nothing this close to it.
export const DETAIL_DEADLINE_MARGIN_MS = 30_000;
const DAY_MS = 86_400_000;

// General-purpose bucket naming rules; the trail name comes from DescribeTrails and is validated before it is
// placed in a request.
export const BucketName = z.string().regex(/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/, "expected an S3 bucket name");

export const S3_APIS = {
  list: "s3:ListBuckets",
  accountPab: "s3control:GetPublicAccessBlock",
  location: "s3:GetBucketLocation",
  pab: "s3:GetPublicAccessBlock",
  policyStatus: "s3:GetBucketPolicyStatus",
  policy: "s3:GetBucketPolicy",
  ownership: "s3:GetBucketOwnershipControls",
  acl: "s3:GetBucketAcl",
  versioning: "s3:GetBucketVersioning",
  logging: "s3:GetBucketLogging",
  lifecycle: "s3:GetBucketLifecycleConfiguration",
} as const satisfies Record<string, ApiName>;

// The IAM action behind each API (expected_actions_denied names actions, not APIs).
const ACTION = {
  list: "s3:ListAllMyBuckets",
  accountPab: "s3:GetAccountPublicAccessBlock",
  location: "s3:GetBucketLocation",
  pab: "s3:GetBucketPublicAccessBlock",
  policyStatus: "s3:GetBucketPolicyStatus",
  policy: "s3:GetBucketPolicy",
  ownership: "s3:GetBucketOwnershipControls",
  acl: "s3:GetBucketAcl",
  versioning: "s3:GetBucketVersioning",
  logging: "s3:GetBucketLogging",
  // The action behind GetBucketLifecycleConfiguration has no "Bucket" in its name (Service Authorization Reference).
  lifecycle: "s3:GetLifecycleConfiguration",
} as const satisfies Record<keyof typeof S3_APIS, IamAction>;

// The 404 that is an answer, per API; any other NotFound (the bucket itself gone) is an error.
const ABSENT = {
  accountPab: ["NoSuchPublicAccessBlockConfiguration"],
  pab: ["NoSuchPublicAccessBlockConfiguration"],
  policyStatus: ["NoSuchBucketPolicy"],
  policy: ["NoSuchBucketPolicy"],
  ownership: ["OwnershipControlsNotFoundError"],
  lifecycle: ["NoSuchLifecycleConfiguration"],
} as const;

// Grantee and owner display names / e-mail addresses are identity text, never evidence (kinds.ts keeps Type, URI, ID,
// Permission); stripped at the boundary like the MFA seed fields in iam.ts.
const ACL_IDENTITY_FIELDS = ["DisplayName", "EmailAddress"] as const;

// GetBucketLocation's legacy spellings (SDK BucketLocationConstraint): an empty constraint is us-east-1, "EU" is
// eu-west-1; the S3 "US Standard" literal happens to equal the IAM global region but means the bucket's home.
const US_STANDARD: Region = "us-east-1";
const EU_LEGACY: Region = "eu-west-1";

// Clients come from the credential broker (src/aws/clients.ts) with forcePathStyle on and followRegionRedirects off, so
// a wrong-region call fails on the host it was sent to instead of following S3 to another one.
export interface S3ClientFactory {
  s3(account: AccountId, region: Region): S3Client;
  // null: this estate routes no S3 Control host; the account-PAB read is declared unmade.
  s3control(account: AccountId): S3ControlReads | null;
}

export interface S3CollectorDeps {
  clients: S3ClientFactory;
  // The run's keyed hasher (evidence `stable_id_h`): a declared gap names the unread bucket in that form, so the differ
  // holds that one record and every other bucket of the account resolves as on any OK receipt.
  keyed: (value: string) => KeyedHash;
}

export interface TrailBucketRef {
  // cloudtrail-posture TrailSummary.s3_bucket; the regions are the deploy's <TRAIL_BUCKET_REGION> (config
  // cloudtrail.trail_bucket_region): the regional S3 hosts beyond the home endpoint the slice may dial, one of which
  // must be the bucket's.
  name: string;
  regions?: readonly Region[];
}

// The daily scan of the other listed buckets. Where the account's own block holds all four settings, only their policies
// are read.
export interface DetailScan {
  max_buckets: number;
  // Read first, in at most half the cap so the rest still take their turn: the buckets the operator declared sensitive,
  // then the ones the baseline holds a finding on (by the keyed hash evidence carries).
  sensitive?: readonly string[];
  held?: ReadonlySet<KeyedHash>;
  // Regions with an S3 route from here, beside the home Region.
  regions?: readonly Region[];
  // Calls of the account's budget left for the reads that run beside this one.
  keep_calls?: number;
}

export interface DetailOutcome {
  read: number;
  over_budget: number;
  outside_scope: number;
}

export interface S3Options {
  trail_bucket?: TrailBucketRef | null;
  detail?: DetailScan;
}

export type ReadStatus = "ok" | "absent" | "failed" | "unread";
export type AccountPabStatus = ReadStatus | "unrouted";
export type TrailBucketRead =
  | "location"
  | "public_access_block"
  | "policy_status"
  | "policy"
  | "ownership_controls"
  | "acl"
  | "versioning"
  | "logging"
  | "lifecycle";
// region_mismatch: the observed region is outside the configured ones; region_unconfigured: none configured and the
// bucket is not in the home region.
export type TrailBucketStatus =
  | "read"
  | "not_owned"
  | "unlisted"
  | "invalid_name"
  | "region_unresolved"
  | "region_mismatch"
  | "region_unconfigured";

export interface TrailBucketOutcome {
  status: TrailBucketStatus;
  region: Region | null;
  region_source: "listed" | "configured" | "located" | null;
  // The observed region is outside the configured ones: the proxy allowlist was rendered for other hosts.
  region_mismatch: boolean;
  reads: Record<TrailBucketRead, ReadStatus>;
}

export interface S3Result extends CollectorResult {
  buckets: number;
  listing_exhausted: boolean;
  account_pab: AccountPabStatus;
  trail_bucket: TrailBucketOutcome | null;
  // null: no scan was asked for.
  detail: DetailOutcome | null;
}

// Boundary schemas: loose so the page keeps every field, typed where the collector reads.
const Bucket = z.looseObject({
  Name: z.string().optional(),
  CreationDate: z.date().optional(),
  BucketRegion: z.string().optional(),
});
const ListBucketsPage = z.looseObject({
  Buckets: z.array(Bucket).optional(),
  Owner: z.looseObject({}).optional(),
  ContinuationToken: z.string().optional(),
});
type ListBucketsPage = z.infer<typeof ListBucketsPage>;
const PabOut = z.looseObject({
  PublicAccessBlockConfiguration: z.looseObject({
    BlockPublicAcls: z.boolean(),
    IgnorePublicAcls: z.boolean(),
    BlockPublicPolicy: z.boolean(),
    RestrictPublicBuckets: z.boolean(),
  }),
});
type PabFlags = z.infer<typeof PabOut>["PublicAccessBlockConfiguration"];
const LocationOut = z.looseObject({ LocationConstraint: z.string().nullish() });
const PolicyStatusOut = z.looseObject({ PolicyStatus: z.looseObject({ IsPublic: z.boolean() }) });
const PolicyString = z.string().min(1);
const PolicyValues = z.union([PolicyString, z.array(PolicyString).min(1)]);
const Principal = z.union([PolicyString, z.record(z.string(), PolicyValues).refine((v) => Object.keys(v).length > 0)]);
const ConditionValue = z.union([z.string(), z.boolean(), z.number()]);
const PolicyStatement = z
  .looseObject({
    Effect: z.enum(["Allow", "Deny"]),
    Principal: Principal.optional(),
    NotPrincipal: Principal.optional(),
    Action: PolicyValues.optional(),
    NotAction: PolicyValues.optional(),
    Resource: PolicyValues.optional(),
    NotResource: PolicyValues.optional(),
    Condition: z
      .record(z.string(), z.record(z.string(), z.union([ConditionValue, z.array(ConditionValue).min(1)])))
      .optional(),
  })
  .refine(
    (s) =>
      (s.Principal === undefined) !== (s.NotPrincipal === undefined) &&
      (s.Action === undefined) !== (s.NotAction === undefined) &&
      (s.Resource === undefined) !== (s.NotResource === undefined),
    "expected a bucket policy statement",
  );
const PolicyDocument = z.looseObject({ Statement: z.union([PolicyStatement, z.array(PolicyStatement)]) });
const PolicyOut = z.looseObject({
  Policy: z.string().refine((value) => {
    try {
      return PolicyDocument.safeParse(parseUnknown(value)).success;
    } catch {
      return false;
    }
  }, "expected a policy document"),
});
const OwnershipOut = z.looseObject({
  OwnershipControls: z.looseObject({
    Rules: z.tuple([
      z.looseObject({ ObjectOwnership: z.enum(["BucketOwnerEnforced", "BucketOwnerPreferred", "ObjectWriter"]) }),
    ]),
  }),
});
const AclGrantee = z.discriminatedUnion("Type", [
  z.looseObject({ Type: z.literal("CanonicalUser"), ID: z.string().min(1), URI: z.never().optional() }),
  z.looseObject({
    Type: z.literal("AmazonCustomerByEmail"),
    EmailAddress: z.string().min(1),
    URI: z.never().optional(),
  }),
  z.looseObject({ Type: z.literal("Group"), URI: z.string().url() }),
]);
const AclOut = z.looseObject({
  Owner: z.looseObject({}).optional(),
  Grants: z.array(
    z.looseObject({
      Grantee: AclGrantee,
      Permission: z.enum(["FULL_CONTROL", "WRITE", "WRITE_ACP", "READ", "READ_ACP"]),
    }),
  ),
});
type AclOut = z.infer<typeof AclOut>;
const VersioningOut = z.looseObject({
  Status: z.enum(["Enabled", "Suspended"]).optional(),
  MFADelete: z.enum(["Enabled", "Disabled"]).optional(),
});
// A bucket with access logging off answers with no LoggingEnabled at all: the read was made, the answer is "off".
const LoggingOut = z.looseObject({ LoggingEnabled: z.looseObject({ TargetBucket: z.string() }).optional() });
const LifecycleOut = z.looseObject({
  Rules: z.array(
    z.looseObject({
      Status: z.enum(["Enabled", "Disabled"]),
      Expiration: z.looseObject({ Days: z.number().int().positive().optional() }).optional(),
    }),
  ),
});

export function regionOfLocationConstraint(constraint: string | null | undefined): Region | null {
  if (constraint === undefined || constraint === null || constraint === "") return US_STANDARD;
  if (constraint === "EU") return EU_LEGACY;
  return Region.safeParse(constraint).success ? constraint : null;
}

function regionOf(value: string | undefined): Region | null {
  return value !== undefined && Region.safeParse(value).success ? value : null;
}

function stripIdentity(o: Record<string, unknown> | undefined): Record<string, unknown> | undefined {
  if (o === undefined) return undefined;
  const copy: Record<string, unknown> = { ...o };
  for (const f of ACL_IDENTITY_FIELDS) delete copy[f];
  return copy;
}

function scrubAcl(o: AclOut): Record<string, unknown> {
  const { Owner, Grants, ...rest } = withoutMetadata(o) as AclOut;
  return {
    ...rest,
    Owner: stripIdentity(Owner),
    Grants: Grants.map((g) => ({ ...g, Grantee: stripIdentity(g.Grantee) })),
  };
}

export { ABSENT as S3_ABSENT, AclOut, OwnershipOut, PabOut, PolicyOut, PolicyStatusOut, scrubAcl };

function unresolved(status: TrailBucketStatus): TrailBucketOutcome {
  return {
    status,
    region: null,
    region_source: null,
    region_mismatch: false,
    reads: {
      location: "unread",
      public_access_block: "unread",
      policy_status: "unread",
      policy: "unread",
      ownership_controls: "unread",
      acl: "unread",
      versioning: "unread",
      logging: "unread",
      lifecycle: "unread",
    },
  };
}

type ReadOutcome = Exclude<ReadStatus, "unread">;
type Refusal = Extract<SingleOutcome<object>, { ok: false }>;
type ExposureRead = "public_access_block" | "policy_status" | "policy" | "ownership_controls" | "acl";
type Read = <O extends object>(
  spec: SingleSpec<O>,
  action: IamAction,
  absent: readonly string[],
  handle: (env: PageEnvelope<O>) => Promise<void> | void,
) => Promise<ReadOutcome>;

// All four settings in force: each set on the bucket or on the account.
function fullyBlocked(own: PabFlags | null, account: PabFlags | null): boolean {
  const on = (f: "BlockPublicAcls" | "IgnorePublicAcls" | "BlockPublicPolicy" | "RestrictPublicBuckets") =>
    own?.[f] === true || account?.[f] === true;
  return on("BlockPublicAcls") && on("IgnorePublicAcls") && on("BlockPublicPolicy") && on("RestrictPublicBuckets");
}

// The order the scan takes buckets in. Past the cap, the names that are no priority move on by a day's share each UTC
// day, so every bucket is reached in turn.
function detailOrder(
  names: readonly string[],
  scan: DetailScan,
  keyed: S3CollectorDeps["keyed"],
  now: number,
): string[] {
  const sorted = [...names].sort();
  if (sorted.length <= scan.max_buckets) return sorted;
  const sensitive = new Set(scan.sensitive ?? []);
  const first = [
    ...sorted.filter((n) => sensitive.has(n)),
    ...sorted.filter((n) => !sensitive.has(n) && scan.held?.has(keyed(n)) === true),
  ].slice(0, Math.floor(scan.max_buckets / 2));
  const taken = new Set(first);
  const rest = sorted.filter((n) => !taken.has(n));
  const start = (Math.floor(now / DAY_MS) * (scan.max_buckets - first.length)) % rest.length;
  return [...first, ...rest.slice(start), ...rest.slice(0, start)];
}

export async function collectS3(
  ctx: ScopeContext,
  deps: S3CollectorDeps,
  sink: PageSink,
  opts: S3Options = {},
): Promise<S3Result> {
  if (ctx.region === "global") throw new RangeError("s3 collector runs on the home-region scope, never on global");
  const home: Region = ctx.region;
  const receipt = new ReceiptBuilder("s3", { account: ctx.account, region: home }, ctx.clock);
  const bucket = `s3/${ctx.account}`;
  const homeClient = deps.clients.s3(ctx.account, home);
  const pageNo = new Map<ApiName, number>();
  // Pages are numbered per API within the scope so the per-bucket single calls stay distinguishable.
  const emit = async <O>(api: ApiName, request: RequestParams, env: PageEnvelope<O>): Promise<void> => {
    const n = (pageNo.get(api) ?? 0) + 1;
    pageNo.set(api, n);
    await sink(rawPage("s3", ctx, { api, request }, { ...env, page: n }));
  };
  // An absence answered by the API is a page of its own, so the normaliser sees "none configured", not nothing.
  const emitAbsence = async (api: ApiName, raw: Record<string, unknown>): Promise<void> => {
    const body: JsonValue = jsonReady({ ...raw, Exists: false });
    const bytes = pageBytes(body);
    receipt.page(bytes, 1);
    await emit(api, {}, { page: 1, out: {}, body, response_sha256: pageDigest(body), bytes, items: 1 });
  };
  const budgetLeft = (): boolean => {
    if (ctx.budget.api_calls.remaining > 0) return true;
    receipt.partial("BudgetExhausted");
    receipt.undrained();
    return false;
  };
  // One read: ok, an answered absence (one of `absent`, no error counted), or a failure folded into the receipt.
  const read: Read = async (spec, action, absent, handle) => {
    if (!budgetLeft()) return "failed";
    const r = await callOnce(ctx, receipt, { ...spec, expectNotFound: absent.length > 0 });
    if (r.ok) {
      await handle(r.env);
      return "ok";
    }
    if (r.stop === "NotFound" && absent.length > 0) {
      if (r.code !== undefined && absent.includes(r.code)) return "absent";
      receipt.error(spec.api, r.code ?? "NotFound");
      receipt.partial("ReadFailed");
      return "failed";
    }
    absorbSingle(receipt, r, { action });
    return "failed";
  };
  // GetBucketLocation against one client; the mapped region is null when the constraint is not a region.
  const location = async (
    client: S3Client,
    name: string,
    ask: Read = read,
  ): Promise<{ status: ReadOutcome; region: Region | null }> => {
    let region: Region | null = null;
    const status = await ask(
      {
        api: S3_APIS.location,
        bucket,
        request: {},
        send: async () => LocationOut.parse(await client.send(new GetBucketLocationCommand({ Bucket: name }))),
        body: (o) => {
          region = regionOfLocationConstraint(o.LocationConstraint);
          return { ...withoutMetadata(o), Bucket: name, Region: region };
        },
      },
      ACTION.location,
      [],
      (env) => emit(S3_APIS.location, {}, env),
    );
    return { status, region };
  };

  const readPolicy = async (client: S3Client, name: string, ask: Read): Promise<ReadOutcome> => {
    const status = await ask(
      {
        api: S3_APIS.policy,
        bucket,
        request: {},
        send: async () => PolicyOut.parse(await client.send(new GetBucketPolicyCommand({ Bucket: name }))),
        body: (o) => ({ ...withoutMetadata(o), Bucket: name, Exists: true }),
      },
      ACTION.policy,
      ABSENT.policy,
      (env) => emit(S3_APIS.policy, {}, env),
    );
    if (status === "absent") await emitAbsence(S3_APIS.policy, { Policy: null, Bucket: name });
    return status;
  };

  // The five reads that say whether anyone outside can read a bucket. `enough` is asked once the bucket's own block has
  // answered. When it is true only the policy is still read: a block stops public access, not a grant to a named account.
  const readExposure = async (
    client: S3Client,
    name: string,
    ask: Read,
    enough?: (own: PabFlags | null) => boolean,
  ): Promise<Record<ExposureRead, ReadStatus>> => {
    const reads: Record<ExposureRead, ReadStatus> = {
      public_access_block: "unread",
      policy_status: "unread",
      policy: "unread",
      ownership_controls: "unread",
      acl: "unread",
    };
    let own: PabFlags | null = null;
    reads.public_access_block = await ask(
      {
        api: S3_APIS.pab,
        bucket,
        request: {},
        send: async () => PabOut.parse(await client.send(new GetPublicAccessBlockCommand({ Bucket: name }))),
        body: (o) => ({ ...withoutMetadata(o), Bucket: name, Exists: true }),
      },
      ACTION.pab,
      ABSENT.pab,
      (env) => {
        own = env.out.PublicAccessBlockConfiguration;
        return emit(S3_APIS.pab, {}, env);
      },
    );
    if (reads.public_access_block === "absent") {
      await emitAbsence(S3_APIS.pab, { PublicAccessBlockConfiguration: null, Bucket: name });
    }
    if (enough?.(own) === true) {
      reads.policy = await readPolicy(client, name, ask);
      return reads;
    }

    reads.policy_status = await ask(
      {
        api: S3_APIS.policyStatus,
        bucket,
        request: {},
        send: async () => PolicyStatusOut.parse(await client.send(new GetBucketPolicyStatusCommand({ Bucket: name }))),
        body: (o) => ({ ...withoutMetadata(o), Bucket: name, Exists: true }),
      },
      ACTION.policyStatus,
      ABSENT.policyStatus,
      (env) => emit(S3_APIS.policyStatus, {}, env),
    );
    if (reads.policy_status === "absent") await emitAbsence(S3_APIS.policyStatus, { PolicyStatus: null, Bucket: name });

    reads.policy = await readPolicy(client, name, ask);

    reads.ownership_controls = await ask(
      {
        api: S3_APIS.ownership,
        bucket,
        request: {},
        send: async () =>
          OwnershipOut.parse(await client.send(new GetBucketOwnershipControlsCommand({ Bucket: name }))),
        body: (o) => ({ ...withoutMetadata(o), Bucket: name, Exists: true }),
      },
      ACTION.ownership,
      ABSENT.ownership,
      (env) => emit(S3_APIS.ownership, {}, env),
    );
    if (reads.ownership_controls === "absent") {
      await emitAbsence(S3_APIS.ownership, { OwnershipControls: null, Bucket: name });
    }

    reads.acl = await ask(
      {
        api: S3_APIS.acl,
        bucket,
        request: {},
        send: async () => AclOut.parse(await client.send(new GetBucketAclCommand({ Bucket: name }))),
        body: (o) => ({ ...scrubAcl(o), Bucket: name }),
      },
      ACTION.acl,
      [],
      (env) => emit(S3_APIS.acl, {}, env),
    );
    return reads;
  };

  const readTrailBucket = async (ref: TrailBucketRef, listedRegion: Region | null): Promise<TrailBucketOutcome> => {
    const name = ref.name;
    const out = unresolved("read");
    const reads = out.reads;
    // The regional reads are not made: the receipt names why, the outcome says what was observed.
    const refuse = (status: TrailBucketStatus, code: string, mismatch: boolean): TrailBucketOutcome => {
      receipt.error(S3_APIS.location, code);
      receipt.declared({
        code,
        subject: "trail_bucket",
        counted: 1,
        total: 1,
        members_hash: sha256Hex(name),
        members: [deps.keyed(name)],
        ...(out.region === null ? {} : { region: out.region }),
      });
      out.status = status;
      out.region_mismatch = mismatch;
      return out;
    };
    // Region: the deploy's regions are the pin — the proxy allowlist was rendered for exactly those hosts — and the
    // bucket's region must be one of them.
    const pins = ref.regions ?? [];
    const [onlyPin] = pins;
    let region: Region;
    if (listedRegion !== null) {
      region = listedRegion;
      out.region_source = "listed";
    } else if (pins.length === 1 && onlyPin !== undefined) {
      region = onlyPin;
      out.region_source = "configured";
    } else {
      const probe = await location(homeClient, name);
      reads.location = probe.status;
      if (probe.status !== "ok" || probe.region === null) {
        if (probe.status === "ok") {
          receipt.error(S3_APIS.location, "UnknownLocationConstraint");
          receipt.partial("ReadFailed");
        }
        out.status = "region_unresolved";
        return out;
      }
      region = probe.region;
      out.region_source = "located";
    }
    out.region = region;
    if (pins.length > 0 && !pins.includes(region)) {
      return refuse("region_mismatch", TRAIL_BUCKET_REGION_MISMATCH, true);
    }
    if (pins.length === 0 && region !== home) {
      return refuse("region_unconfigured", TRAIL_BUCKET_REGION_UNCONFIGURED, false);
    }
    const client = region === home ? homeClient : deps.clients.s3(ctx.account, region);
    // The host that serves the reads answers the location first, unless it already has: a home probe speaks for the
    // home host only.
    if (out.region_source !== "located" || region !== home) {
      const confirm = await location(client, name);
      reads.location = confirm.status;
      if (confirm.status !== "ok") {
        // The host did not answer for this bucket (a redirect, a denial): every other read would fail the same way.
        out.status = "region_unresolved";
        return out;
      }
      if (confirm.region === null) {
        receipt.error(S3_APIS.location, "UnknownLocationConstraint");
        receipt.partial("ReadFailed");
        out.status = "region_unresolved";
        return out;
      }
      if (confirm.region !== region) {
        out.region = confirm.region;
        return refuse("region_mismatch", TRAIL_BUCKET_REGION_MISMATCH, true);
      }
    }

    Object.assign(reads, await readExposure(client, name, read));

    reads.versioning = await read(
      {
        api: S3_APIS.versioning,
        bucket,
        request: {},
        send: async () => VersioningOut.parse(await client.send(new GetBucketVersioningCommand({ Bucket: name }))),
        body: (o) => ({ ...withoutMetadata(o), Bucket: name }),
      },
      ACTION.versioning,
      [],
      (env) => emit(S3_APIS.versioning, {}, env),
    );

    // Whether the audit log's own bucket records who reads it, and how long it keeps what it holds (V-002).
    reads.logging = await read(
      {
        api: S3_APIS.logging,
        bucket,
        request: {},
        send: async () => LoggingOut.parse(await client.send(new GetBucketLoggingCommand({ Bucket: name }))),
        body: (o) => ({ ...withoutMetadata(o), Bucket: name }),
      },
      ACTION.logging,
      [],
      (env) => emit(S3_APIS.logging, {}, env),
    );

    reads.lifecycle = await read(
      {
        api: S3_APIS.lifecycle,
        bucket,
        request: {},
        send: async () =>
          LifecycleOut.parse(await client.send(new GetBucketLifecycleConfigurationCommand({ Bucket: name }))),
        body: (o) => ({ ...withoutMetadata(o), Bucket: name, Exists: true }),
      },
      ACTION.lifecycle,
      ABSENT.lifecycle,
      (env) => emit(S3_APIS.lifecycle, {}, env),
    );
    if (reads.lifecycle === "absent") await emitAbsence(S3_APIS.lifecycle, { Rules: null, Bucket: name });
    return out;
  };

  const listed = new Map<string, Region | null>();

  const readDetails = async (
    scan: DetailScan,
    trailName: string | undefined,
    account: PabFlags | null,
  ): Promise<DetailOutcome> => {
    const out: DetailOutcome = { read: 0, over_budget: 0, outside_scope: 0 };
    const accountBlocked = fullyBlocked(null, account);
    const routed = new Set<Region>([home, ...(scan.regions ?? [])]);
    const outside = (region: Region): void => {
      receipt.error(S3_APIS.list, `${REGION_OUTSIDE_SCOPE}.${region}`);
      out.outside_scope += 1;
    };
    const names: string[] = [];
    for (const [name, region] of listed) {
      if (name === trailName || !BucketName.safeParse(name).success) continue;
      if (region === null || routed.has(region)) names.push(name);
      else outside(region);
    }
    const began = ctx.clock.now();
    const stopAt = Math.min(
      began + DETAIL_WALL_MS,
      (ctx.budget.deadline_ms ?? Number.POSITIVE_INFINITY) - DETAIL_DEADLINE_MARGIN_MS,
    );
    // Reads in flight have not spent their call yet, so each one counts against what is left.
    let asking = 0;
    const spent = (): boolean =>
      ctx.signal?.aborted === true ||
      ctx.clock.now() >= stopAt ||
      ctx.budget.api_calls.remaining - asking <= (scan.keep_calls ?? 0);
    const answered = new Set<IamAction>();
    const refused = new Map<IamAction, Refusal[]>();
    // Refusals that left a policy unread behind a full block, where no other check says the bucket went unread.
    const hidden: Refusal[] = [];
    const readOne = async (name: string): Promise<"read" | "cut" | "unplaced"> => {
      let cut = false;
      let gone = false;
      let blocked = accountBlocked;
      const ask: Read = async (spec, action, absent, handle) => {
        if (gone) return "failed";
        if (cut || spent()) {
          cut = true;
          return "failed";
        }
        asking += 1;
        const r = await callOnce(ctx, receipt, { ...spec, expectNotFound: true }).finally(() => {
          asking -= 1;
        });
        if (r.ok) {
          answered.add(action);
          await handle(r.env);
          return "ok";
        }
        if (r.stop === "NotFound") {
          if (r.code !== undefined && absent.includes(r.code)) {
            answered.add(action);
            return "absent";
          }
          // Deleted since the listing.
          gone = true;
          receipt.listedReadGap(spec.api, "vanished", deps.keyed(name));
          return "failed";
        }
        if (r.stop === "AccessDenied") {
          refused.set(action, [...(refused.get(action) ?? []), r]);
          if (blocked) hidden.push(r);
        } else absorbSingle(receipt, r);
        return "failed";
      };
      let region = listed.get(name) ?? null;
      if (region === null) {
        const probe = await location(homeClient, name, ask);
        if (probe.region === null) return cut ? "cut" : "unplaced";
        region = probe.region;
        if (!routed.has(region)) {
          outside(region);
          return "unplaced";
        }
      }
      const client = region === home ? homeClient : deps.clients.s3(ctx.account, region);
      if (accountBlocked) await readPolicy(client, name, ask);
      else
        await readExposure(client, name, ask, (own) => {
          blocked = fullyBlocked(own, account);
          return blocked;
        });
      return cut ? "cut" : "read";
    };

    const order = detailOrder(names, scan, deps.keyed, began);
    const queue = order.slice(0, scan.max_buckets);
    out.over_budget = order.length - queue.length;
    let next = 0;
    let stopped = false;
    const worker = async (): Promise<void> => {
      for (let name = queue[next++]; name !== undefined; name = queue[next++]) {
        const how = spent() ? "cut" : await readOne(name);
        if (how === "read") out.read += 1;
        if (how !== "cut") continue;
        out.over_budget += 1;
        stopped = true;
      }
    };
    await Promise.all(Array.from({ length: DETAIL_CONCURRENCY }, worker));
    if (stopped) {
      receipt.partial("BudgetExhausted");
      receipt.undrained();
    }
    for (let i = 0; i < out.over_budget; i += 1) receipt.error(S3_APIS.list, DETAIL_BUDGET_EXHAUSTED);
    // A bucket's own policy may refuse the read, and that is the bucket's gap: its denial is on the receipt, and V-015
    // reports the bucket unread. Behind a full block V-015 has nothing left to decide, so there the receipt itself says
    // the read is partial. The permission is missing when AWS names Warden's own policy, or when no bucket allowed it.
    for (const [action, denials] of refused) {
      const missing = denials.filter((d) => !outsideAllowSet(d) && (!unnamedDenial(d) || !answered.has(action)));
      for (const d of missing) absorbSingle(receipt, d, { action });
    }
    for (const d of hidden) absorbSingle(receipt, d);
    return out;
  };

  // 1. ListBuckets: the primary read; denied ⇒ FAILED(AccessDenied).
  const listRequest: RequestParams = { MaxBuckets: LIST_BUCKETS_PAGE_SIZE };
  const list = await paginate<ListBucketsPage>(
    ctx,
    receipt,
    {
      api: S3_APIS.list,
      bucket,
      request: listRequest,
      send: async (token) =>
        ListBucketsPage.parse(
          await homeClient.send(
            new ListBucketsCommand({ MaxBuckets: LIST_BUCKETS_PAGE_SIZE, ContinuationToken: token }),
          ),
        ),
      nextToken: (o) => o.ContinuationToken,
      items: (o) => o.Buckets?.length ?? 0,
      body: (o) => ({ ...withoutMetadata(o), Owner: stripIdentity(o.Owner) }),
    },
    async (env) => {
      for (const b of env.out.Buckets ?? []) if (b.Name !== undefined) listed.set(b.Name, regionOf(b.BucketRegion));
      await emit(S3_APIS.list, listRequest, env);
    },
  );
  absorb(receipt, list, { primary: true, action: ACTION.list });
  if (receipt.isFailed) {
    return {
      receipt: receipt.finish(),
      buckets: 0,
      listing_exhausted: false,
      account_pab: "unread",
      trail_bucket: opts.trail_bucket ? unresolved("unlisted") : null,
      detail: null,
    };
  }

  // 2. Account public access block (S3 Control): absent ⇒ nothing blocked, said on a page. No route on this estate
  //    ⇒ the read is declared unmade on the receipt and no page exists: the kind's absence keeps V-015a's account
  //    half UNOBSERVED.
  const control = deps.clients.s3control(ctx.account);
  let accountPab: AccountPabStatus;
  let accountFlags: PabFlags | null = null;
  if (control === null) {
    receipt.error(S3_APIS.accountPab, S3_CONTROL_UNROUTED);
    receipt.declared({
      code: S3_CONTROL_UNROUTED,
      subject: "account_pab",
      counted: 1,
      total: 1,
      members_hash: sha256Hex(ACCOUNT_PAB_STABLE_ID),
      members: [deps.keyed(ACCOUNT_PAB_STABLE_ID)],
    });
    ctx.log.warn("collect.s3.account_pab_unread", { account: logId("account_id", ctx.account) });
    accountPab = "unrouted";
  } else {
    accountPab = await read(
      {
        api: S3_APIS.accountPab,
        bucket,
        request: {},
        send: async () => PabOut.parse(await control.getPublicAccessBlock({ AccountId: ctx.account })),
        body: (o) => ({ ...withoutMetadata(o), AccountId: ctx.account, Exists: true }),
      },
      ACTION.accountPab,
      ABSENT.accountPab,
      (env) => {
        accountFlags = env.out.PublicAccessBlockConfiguration;
        return emit(S3_APIS.accountPab, {}, env);
      },
    );
    if (accountPab === "absent") {
      await emitAbsence(S3_APIS.accountPab, { PublicAccessBlockConfiguration: null, AccountId: ctx.account });
    }
  }

  // 3. The trail bucket, in the account that lists it; elsewhere the slice is not this scope's to read.
  let trail: TrailBucketOutcome | null = null;
  if (opts.trail_bucket) {
    const ref = opts.trail_bucket;
    if (!BucketName.safeParse(ref.name).success) {
      receipt.error(S3_APIS.location, "InvalidBucketName");
      receipt.partial("FieldPolicy");
      trail = unresolved("invalid_name");
    } else if (!listed.has(ref.name)) {
      trail = unresolved(list.exhausted ? "not_owned" : "unlisted");
    } else {
      trail = await readTrailBucket(ref, listed.get(ref.name) ?? null);
    }
  }

  // 4. Every other bucket, on the daily scan.
  const detail =
    opts.detail === undefined ? null : await readDetails(opts.detail, opts.trail_bucket?.name, accountFlags);

  return {
    receipt: receipt.finish(),
    buckets: listed.size,
    listing_exhausted: list.exhausted,
    account_pab: accountPab,
    trail_bucket: trail,
    detail,
  };
}
