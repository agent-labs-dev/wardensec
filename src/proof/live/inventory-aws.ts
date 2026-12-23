import { gunzipSync } from "node:zlib";
import { ListEventDataStoresCommand, ListTagsCommand } from "@aws-sdk/client-cloudtrail";
import { DescribeLogGroupsCommand } from "@aws-sdk/client-cloudwatch-logs";
import { DescribeRepositoriesCommand } from "@aws-sdk/client-ecr";
import { DescribeTasksCommand } from "@aws-sdk/client-ecs";
import {
  GetGroupCommand,
  GetInstanceProfileCommand,
  GetOpenIDConnectProviderCommand,
  GetPolicyCommand,
  GetRoleCommand,
  GetUserCommand,
  ListOpenIDConnectProvidersCommand,
  ListOpenIDConnectProviderTagsCommand,
  ListRolesCommand,
  ListRoleTagsCommand,
  ListUsersCommand,
  ListUserTagsCommand,
} from "@aws-sdk/client-iam";
import { DescribeKeyCommand } from "@aws-sdk/client-kms";
import { GetFunctionCommand } from "@aws-sdk/client-lambda";
import { GetObjectCommand, HeadBucketCommand, ListBucketsCommand, ListObjectsV2Command } from "@aws-sdk/client-s3";
import { DescribeSecretCommand } from "@aws-sdk/client-secrets-manager";
import { GetTopicAttributesCommand } from "@aws-sdk/client-sns";
import { GetParameterCommand } from "@aws-sdk/client-ssm";
import type { Transport } from "../../awslite/http.js";
import { dynamoDbTables } from "../../awslite/svc/dynamodb.js";
import { sqsClient } from "../../awslite/svc/sqs.js";
import { taggingClient } from "../../awslite/svc/tagging.js";
import { GLOBAL_REGION } from "../../model/primitives.js";
import { inflate } from "../digest.js";
import { csvRows } from "../evidence.js";
import { QUERY_COLUMNS } from "../lake.js";
import { LAKE_RESULTS_PREFIX, recordsBucket } from "../module/names.js";
import { checkRun, PROOF_PATH, ProofRenderError, RUN_TAG } from "../names.js";
import { isProofPrincipal, principalMatch } from "../principal-match.js";
import { type EstateAccess, isNotFound } from "./estate.js";
import type { Described, InventoryReads, KubeRef, RunScope, StoreRead, TaggedArn } from "./inventory.js";
import type { TrailReads } from "./measure.js";
import { trailBase } from "./measure.js";
import type { TrailGet } from "./measure-aws.js";

// The lister's reads (inventory.ts InventoryReads) over an estate access: every call here is a List, Describe, Get or
// Head of one thing, in the account that owns it, on that account's read session. Nothing is changed. Whatever cannot be
// read stops the read with the reason; nothing is skipped, so "left behind: nothing" is never printed for want of a
// look. A resource of a kind this file cannot describe is taken to still exist: the lister counts it, and a person sees
// it named, rather than a kind nobody checked passing for gone.

const MAX_PAGES = 400;
const MAX_RESULT_BYTES = 256 * 1024 * 1024;
const MAX_ROW_FILES = 2000;

const ARN = /^arn:(aws[a-z-]*):([a-z0-9-]+):([a-z0-9-]*):(\d{12}|):(.+)$/;

interface Parts {
  readonly partition: string;
  readonly service: string;
  readonly region: string;
  readonly account: string;
  readonly resource: string;
}

function partsOf(arn: string): Parts {
  const m = ARN.exec(arn);
  if (m === null) throw new ProofRenderError(`"${arn}" is not an ARN`);
  return {
    partition: m[1] as string,
    service: m[2] as string,
    region: m[3] as string,
    account: m[4] as string,
    resource: m[5] as string,
  };
}

const iso = (d: Date | undefined): string | null =>
  d instanceof Date && !Number.isNaN(d.getTime()) ? d.toISOString() : null;
const gone: Described = { exists: false, created_at: null };

export interface InventoryAwsOptions {
  /** The run's anchor: the saved Lake results, or the trail, are where its CloudTrail rows are read from. */
  readonly anchor: "lake" | "trail";
  /** The accounts of the order's scope: a bucket's name carries no account, so each is asked. */
  readonly accounts: readonly string[];
  /** The trail's reads, for a run anchored on the trail (measure-aws.ts). */
  readonly trail?: TrailReads & TrailGet;
  /** One cluster's API server, by its ARN, on the session the caller uses there. */
  /** The transport awslite calls go through (tagging, SQS, DynamoDB); the default is its own HTTPS. */
  readonly transport?: Transport;
  readonly kube: (cluster: string) => { labelled(cluster: string, run: string): Promise<readonly KubeRef[]> };
}

type Pageable<T> = { readonly Marker?: string; readonly IsTruncated?: boolean } & T;

export function awsInventoryReads(e: EstateAccess, o: InventoryAwsOptions): InventoryReads {
  const creds = async (account: string) => await e.lite(account);

  async function pages<T>(
    read: (marker: string | undefined) => Promise<{ items: readonly T[]; next: string | undefined }>,
  ): Promise<T[]> {
    const out: T[] = [];
    let marker: string | undefined;
    for (let i = 0; i < MAX_PAGES; i += 1) {
      const r = await read(marker);
      out.push(...r.items);
      if (r.next === undefined) return out;
      marker = r.next;
    }
    throw new ProofRenderError(`more than ${MAX_PAGES} pages of one list`);
  }
  const marked = <T extends Pageable<unknown>>(r: T, items: readonly unknown[]) => ({
    items,
    next: r.IsTruncated === true ? r.Marker : undefined,
  });

  const describeBucket = async (name: string): Promise<Described> => {
    let seen = false;
    for (const account of o.accounts) {
      let region = e.home_region;
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const s3 = await e.sdk("s3", account, region);
        try {
          await s3.send(new HeadBucketCommand({ Bucket: name }));
        } catch (err) {
          if (isNotFound(err, "NotFound", "NoSuchBucket")) break;
          const hdr = (err as { $response?: { headers?: Record<string, string> } }).$response?.headers?.[
            "x-amz-bucket-region"
          ];
          if (attempt === 0 && typeof hdr === "string" && hdr !== region) {
            region = hdr;
            continue;
          }
          // Forbidden in this account: the bucket exists and is another account's, or this one's and unreadable.
          seen = true;
          break;
        }
        seen = true;
        let made: string | null = null;
        try {
          const l = await s3.send(new ListBucketsCommand({ Prefix: name, MaxBuckets: 10 }));
          made = iso((l.Buckets ?? []).find((b) => b.Name === name)?.CreationDate);
        } catch {
          made = null;
        }
        return { exists: true, created_at: made };
      }
    }
    return seen ? { exists: true, created_at: null } : gone;
  };

  async function describeIam(p: Parts): Promise<Described> {
    const iam = await e.sdk("iam", p.account, GLOBAL_REGION);
    const [type, ...rest] = p.resource.split("/");
    const name = rest[rest.length - 1] ?? "";
    try {
      switch (type) {
        case "role":
          return {
            exists: true,
            created_at: iso((await iam.send(new GetRoleCommand({ RoleName: name }))).Role?.CreateDate),
          };
        case "user":
          return {
            exists: true,
            created_at: iso((await iam.send(new GetUserCommand({ UserName: name }))).User?.CreateDate),
          };
        case "policy":
          return {
            exists: true,
            created_at: iso(
              (
                await iam.send(
                  new GetPolicyCommand({ PolicyArn: `arn:${p.partition}:iam::${p.account}:${p.resource}` }),
                )
              ).Policy?.CreateDate,
            ),
          };
        case "instance-profile":
          return {
            exists: true,
            created_at: iso(
              (await iam.send(new GetInstanceProfileCommand({ InstanceProfileName: name }))).InstanceProfile
                ?.CreateDate,
            ),
          };
        case "group":
          return {
            exists: true,
            created_at: iso((await iam.send(new GetGroupCommand({ GroupName: name }))).Group?.CreateDate),
          };
        case "oidc-provider":
          return {
            exists: true,
            created_at: iso(
              (
                await iam.send(
                  new GetOpenIDConnectProviderCommand({
                    OpenIDConnectProviderArn: `arn:${p.partition}:iam::${p.account}:${p.resource}`,
                  }),
                )
              ).CreateDate,
            ),
          };
        default:
          return { exists: true, created_at: null };
      }
    } catch (err) {
      if (isNotFound(err, "NoSuchEntity")) return gone;
      throw err;
    }
  }

  async function describeOther(p: Parts): Promise<Described> {
    const kind = p.resource.split(/[/:]/)[0] ?? "";
    switch (p.service) {
      case "secretsmanager": {
        const sm = await e.sdk("secretsmanager", p.account, p.region);
        try {
          const r = await sm.send(
            new DescribeSecretCommand({
              SecretId: `arn:${p.partition}:secretsmanager:${p.region}:${p.account}:${p.resource}`,
            }),
          );
          // A secret scheduled for deletion is already out of use; the runner deletes without a recovery window.
          return r.DeletedDate === undefined ? { exists: true, created_at: iso(r.CreatedDate) } : gone;
        } catch (err) {
          if (isNotFound(err, "ResourceNotFoundException")) return gone;
          throw err;
        }
      }
      case "ssm": {
        if (kind !== "parameter") return { exists: true, created_at: null };
        const ssm = await e.sdk("ssm", p.account, p.region);
        try {
          await ssm.send(
            new GetParameterCommand({ Name: `/${p.resource.slice("parameter/".length).replace(/^\//, "")}` }),
          );
          return { exists: true, created_at: null };
        } catch (err) {
          if (isNotFound(err, "ParameterNotFound")) return gone;
          throw err;
        }
      }
      case "logs": {
        const name = p.resource.replace(/^log-group:/, "").replace(/:\*$/, "");
        const logs = await e.sdk("logs", p.account, p.region);
        const r = await logs.send(new DescribeLogGroupsCommand({ logGroupNamePrefix: name }));
        const g = (r.logGroups ?? []).find((x) => x.logGroupName === name);
        return g === undefined
          ? gone
          : { exists: true, created_at: g.creationTime === undefined ? null : new Date(g.creationTime).toISOString() };
      }
      case "lambda": {
        if (kind !== "function") return { exists: true, created_at: null };
        const lam = await e.sdk("lambda", p.account, p.region);
        try {
          await lam.send(new GetFunctionCommand({ FunctionName: p.resource.split(":")[1] ?? "" }));
          return { exists: true, created_at: null };
        } catch (err) {
          if (isNotFound(err, "ResourceNotFoundException")) return gone;
          throw err;
        }
      }
      case "ecr": {
        const ecr = await e.sdk("ecr", p.account, p.region);
        try {
          const r = await ecr.send(
            new DescribeRepositoriesCommand({ repositoryNames: [p.resource.replace(/^repository\//, "")] }),
          );
          return { exists: true, created_at: iso(r.repositories?.[0]?.createdAt) };
        } catch (err) {
          if (isNotFound(err, "RepositoryNotFoundException")) return gone;
          throw err;
        }
      }
      case "kms": {
        if (kind !== "key") return { exists: true, created_at: null };
        const kms = await e.sdk("kms", p.account, p.region);
        try {
          const r = await kms.send(new DescribeKeyCommand({ KeyId: p.resource.slice("key/".length) }));
          return r.KeyMetadata?.KeyState === "PendingDeletion"
            ? gone
            : { exists: true, created_at: iso(r.KeyMetadata?.CreationDate) };
        } catch (err) {
          if (isNotFound(err, "NotFoundException")) return gone;
          throw err;
        }
      }
      case "sns": {
        const sns = await e.sdk("sns", p.account, p.region);
        try {
          await sns.send(
            new GetTopicAttributesCommand({
              TopicArn: `arn:${p.partition}:sns:${p.region}:${p.account}:${p.resource}`,
            }),
          );
          return { exists: true, created_at: null };
        } catch (err) {
          if (isNotFound(err, "NotFound", "NotFoundException")) return gone;
          throw err;
        }
      }
      case "sqs": {
        const c = await creds(p.account);
        const url = await sqsClient({ region: p.region, credentials: () => c, transport: o.transport }).getQueueUrl(
          p.resource,
          p.account,
        );
        return url === null ? gone : { exists: true, created_at: null };
      }
      case "dynamodb": {
        const c = await creds(p.account);
        const t = await dynamoDbTables({
          region: p.region,
          credentials: () => c,
          transport: o.transport,
        }).describeTable(p.resource.replace(/^table\//, ""));
        return t === null ? gone : { exists: true, created_at: t.created_at };
      }
      case "ecs": {
        if (kind !== "task") return { exists: true, created_at: null };
        const [, cluster, id] = p.resource.split("/");
        const ecs = await e.sdk("ecs", p.account, p.region);
        const r = await ecs.send(new DescribeTasksCommand({ cluster: cluster ?? "", tasks: [id ?? ""] }));
        const t = r.tasks?.[0];
        // A stopped task is not left behind; one ECS does not know any longer is gone.
        return t === undefined || t.lastStatus === "STOPPED" ? gone : { exists: true, created_at: iso(t.createdAt) };
      }
      default:
        return { exists: true, created_at: null };
    }
  }

  async function savedLakeRows(run: string, accounts: readonly string[]): Promise<unknown[]> {
    const s3 = await e.sdk("s3", e.hub_account, e.home_region);
    const bucket = recordsBucket(e.hub_account, e.home_region);
    const rows: unknown[] = [];
    for (const account of accounts) {
      const prefix = `${LAKE_RESULTS_PREFIX}${run}/${account}/`;
      const keys: string[] = [];
      let token: string | undefined;
      for (let i = 0; i < MAX_PAGES; i += 1) {
        const r = await s3.send(
          new ListObjectsV2Command({
            Bucket: bucket,
            Prefix: prefix,
            ...(token === undefined ? {} : { ContinuationToken: token }),
          }),
        );
        for (const c of r.Contents ?? [])
          if (c.Key !== undefined && /\/result_\d{1,6}\.csv\.gz$/.test(c.Key)) keys.push(c.Key);
        if (r.IsTruncated !== true) break;
        token = r.NextContinuationToken;
      }
      if (keys.length === 0)
        throw new ProofRenderError(
          `no saved Lake results for account ${account}: the run's create rows cannot be read, so nothing is called clean`,
        );
      if (keys.length > MAX_ROW_FILES)
        throw new ProofRenderError(`account ${account}: more than ${MAX_ROW_FILES} result files`);
      let bytes = 0;
      for (const key of keys.sort()) {
        const got = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
        const body = Buffer.from(
          await (got.Body as { transformToByteArray(): Promise<Uint8Array> }).transformToByteArray(),
        );
        bytes += body.length;
        if (bytes > MAX_RESULT_BYTES)
          throw new ProofRenderError(`account ${account}: the saved results are too large to read`);
        const [head, ...lines] = csvRows(Buffer.from(inflate(body)).toString("utf8"));
        if (head === undefined) continue;
        for (const c of QUERY_COLUMNS) if (!head.includes(c)) throw new ProofRenderError(`${key}: no ${c} column`);
        for (const line of lines) {
          const row: Record<string, unknown> = {};
          head.forEach((name, i) => {
            const v = line[i] ?? "";
            if (["userIdentity", "resources", "requestParameters", "responseElements"].includes(name)) {
              try {
                row[name] = v === "" ? null : JSON.parse(v);
              } catch {
                throw new ProofRenderError(`${key}: the ${name} column of an event is not JSON`);
              }
            } else row[name] = v === "" ? undefined : v;
          });
          rows.push(row);
        }
      }
    }
    return rows;
  }

  /** The run's rows from the trail (the fallback anchor): only a proof principal's own events are kept. */
  async function trailRows(scope: RunScope): Promise<unknown[]> {
    const t = o.trail;
    if (t === undefined) throw new ProofRenderError("this run anchored on the trail, and no trail read was given");
    const match = principalMatch(scope.run, scope.partition ?? "aws");
    const from = Date.parse(scope.not_before);
    const now = Date.now();
    const days: string[] = [];
    for (
      let d = Date.UTC(new Date(from).getUTCFullYear(), new Date(from).getUTCMonth(), new Date(from).getUTCDate());
      d <= now;
      d += 86_400_000
    ) {
      const x = new Date(d);
      days.push(
        `${x.getUTCFullYear()}/${String(x.getUTCMonth() + 1).padStart(2, "0")}/${String(x.getUTCDate()).padStart(2, "0")}/`,
      );
    }
    const keep: unknown[] = [];
    let bytes = 0;
    for (const account of scope.accounts) {
      const loc = await t.trail(account);
      if (loc === null)
        throw new ProofRenderError(
          `no CloudTrail trail delivers account ${account}'s events: the run's create rows cannot be read`,
        );
      const base = trailBase(loc, account);
      for (const region of await t.prefixes(loc.bucket, base)) {
        for (const day of days) {
          for (const obj of await t.objects(loc.bucket, `${region}${day}`)) {
            if (Date.parse(obj.last_modified) < from) continue;
            bytes += obj.size;
            if (bytes > MAX_RESULT_BYTES) throw new ProofRenderError("the run's trail files are too large to read");
            const body = Buffer.from(gunzipSync(Buffer.from(await t.get(loc.bucket, obj.key)))).toString("utf8");
            let doc: unknown;
            try {
              doc = JSON.parse(body);
            } catch {
              throw new ProofRenderError(`${obj.key} is not a CloudTrail log file`);
            }
            const records = (doc as { Records?: unknown }).Records;
            if (!Array.isArray(records)) throw new ProofRenderError(`${obj.key} has no Records`);
            for (const r of records) if (isProofPrincipal(r, match)) keep.push(r);
          }
        }
      }
    }
    return keep;
  }

  return {
    async tagged(account, region, run) {
      const c = await creds(account);
      const tag = taggingClient({ region, credentials: () => c, transport: o.transport });
      const out: string[] = [];
      let token: string | null = null;
      for (let i = 0; i < MAX_PAGES; i += 1) {
        const page = await tag.getResources([{ key: RUN_TAG, values: [checkRun(run)] }], token);
        out.push(...page.items.map((x) => x.arn));
        if (page.next === null) return out;
        token = page.next;
      }
      throw new ProofRenderError(`more than ${MAX_PAGES} pages of tagged resources`);
    },

    async principals(account): Promise<readonly TaggedArn[]> {
      const iam = await e.sdk("iam", account, GLOBAL_REGION);
      const roles = await pages(async (marker) => {
        const r = await iam.send(
          new ListRolesCommand({ PathPrefix: PROOF_PATH, ...(marker === undefined ? {} : { Marker: marker }) }),
        );
        return marked(r, r.Roles ?? []) as { items: NonNullable<typeof r.Roles>; next: string | undefined };
      });
      const users = await pages(async (marker) => {
        const r = await iam.send(
          new ListUsersCommand({ PathPrefix: PROOF_PATH, ...(marker === undefined ? {} : { Marker: marker }) }),
        );
        return marked(r, r.Users ?? []) as { items: NonNullable<typeof r.Users>; next: string | undefined };
      });
      const out: TaggedArn[] = [];
      for (const r of roles) {
        if (r.Arn === undefined || r.RoleName === undefined) continue;
        const t = await iam.send(new ListRoleTagsCommand({ RoleName: r.RoleName }));
        out.push({ arn: r.Arn, run_tag: (t.Tags ?? []).find((x) => x.Key === RUN_TAG)?.Value ?? null });
      }
      for (const u of users) {
        if (u.Arn === undefined || u.UserName === undefined) continue;
        const t = await iam.send(new ListUserTagsCommand({ UserName: u.UserName }));
        out.push({ arn: u.Arn, run_tag: (t.Tags ?? []).find((x) => x.Key === RUN_TAG)?.Value ?? null });
      }
      return out;
    },

    async oidcProviders(account): Promise<readonly TaggedArn[]> {
      const iam = await e.sdk("iam", account, GLOBAL_REGION);
      const list = await iam.send(new ListOpenIDConnectProvidersCommand({}));
      const out: TaggedArn[] = [];
      for (const p of list.OpenIDConnectProviderList ?? []) {
        if (p.Arn === undefined) continue;
        const t = await iam.send(new ListOpenIDConnectProviderTagsCommand({ OpenIDConnectProviderArn: p.Arn }));
        out.push({ arn: p.Arn, run_tag: (t.Tags ?? []).find((x) => x.Key === RUN_TAG)?.Value ?? null });
      }
      return out;
    },

    async stores(account, region): Promise<readonly StoreRead[]> {
      const ct = await e.sdk("cloudtrail", account, region);
      const out: StoreRead[] = [];
      let token: string | undefined;
      for (let i = 0; i < MAX_PAGES; i += 1) {
        const r = await ct.send(new ListEventDataStoresCommand(token === undefined ? {} : { NextToken: token }));
        for (const s of r.EventDataStores ?? []) {
          if (s.EventDataStoreArn === undefined || s.Name === undefined) continue;
          const tags = await ct.send(new ListTagsCommand({ ResourceIdList: [s.EventDataStoreArn] }));
          const list = tags.ResourceTagList?.[0]?.TagsList ?? [];
          out.push({
            arn: s.EventDataStoreArn,
            name: s.Name,
            status: s.Status ?? "UNKNOWN",
            run_tag: list.find((x) => x.Key === RUN_TAG)?.Value ?? null,
          });
        }
        if (r.NextToken === undefined) return out;
        token = r.NextToken;
      }
      throw new ProofRenderError(`more than ${MAX_PAGES} pages of event data stores`);
    },

    async rows(scope) {
      checkRun(scope.run);
      return o.anchor === "lake" ? await savedLakeRows(scope.run, scope.accounts) : await trailRows(scope);
    },

    async describe(arn) {
      const p = partsOf(arn);
      if (p.service === "s3") return await describeBucket(p.resource.split("/")[0] ?? "");
      if (p.service === "iam") return await describeIam(p);
      return await describeOther(p);
    },

    async labelled(cluster, run) {
      return await o.kube(cluster).labelled(cluster, checkRun(run));
    },
  };
}
