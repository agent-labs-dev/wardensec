import { z } from "zod";
import { AwsError } from "../awslite/http.js";
import { bool, doc, list, num, opt, req, str, struct } from "../awslite/shape.js";
import { AwsCallError, type AwsCaller, callAllListed, callAllPages } from "./aws-call.js";
import { FENCE_POLICY_KIND, fenceArn } from "./fence-policy.js";
import type { RetainedInput } from "./retained.js";

const INSTALL = "wardensec:install";
const Tags = z.array(z.object({ Key: z.string(), Value: z.string() }));
const Repository = z.object({
  registryId: z.string(),
  repositoryName: z.string(),
  repositoryArn: z.string(),
  createdAt: z.date(),
});
const Buckets = z.object({
  Buckets: z.array(z.object({ Name: z.string(), CreationDate: z.date() })),
  ContinuationToken: z.string().optional(),
});

const Text = str({ maxLength: 1024 });
const LogGroups = struct({
  logGroups: req(
    list(
      struct({
        logGroupName: req(Text),
        logGroupArn: opt(Text),
        arn: opt(Text),
        creationTime: req(num()),
      }),
      { maxItems: 50 },
    ),
  ),
  nextToken: opt(Text),
});
const KeyInfo = struct({
  KeyMetadata: req(struct({ KeyId: req(Text), Arn: req(Text) })),
});
const KeyTags = struct({
  Tags: req(list(struct({ TagKey: req(Text), TagValue: req(Text) }), { maxItems: 50 })),
  Truncated: req(bool()),
});

export function scopedKmsKeyArn(
  scope: { readonly account: string; readonly region: string; readonly partition?: string },
  id: string,
): string | null {
  const prefix = `arn:${scope.partition ?? "aws"}:kms:${scope.region}:${scope.account}:key/`;
  const key = id.startsWith(prefix) ? id.slice(prefix.length) : id;
  return /^(?:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|mrk-[a-f0-9]{32})$/.test(key) ? prefix + key : null;
}

export const needsContinuity = (kind: string): boolean =>
  kind === FENCE_POLICY_KIND ||
  kind === "AWS::S3::Bucket" ||
  kind === "AWS::Logs::LogGroup" ||
  kind === "AWS::KMS::Alias" ||
  kind === "AWS::ECR::Repository";

export async function retainedIdentity(
  x: RetainedInput,
  kind: string,
  id: string,
  region: string,
  install: string,
  approval = false,
): Promise<string | null> {
  const at = { region };
  const partition = x.partition ?? "aws";
  if (kind === FENCE_POLICY_KIND) {
    if (id !== fenceArn({ partition, account: x.account, install })) throw new Error("policy identity not approved");
    return (await readFencePolicy(x.admin, id))?.PolicyId ?? null;
  }
  if (kind === "AWS::S3::Bucket") {
    try {
      const listed = await callAllListed(
        x.admin,
        "s3",
        "ListBuckets",
        { Prefix: id, MaxBuckets: 1000 },
        Buckets,
        "Buckets",
        at,
      );
      const exact = listed.Buckets.filter((b) => b.Name === id);
      if (exact.length === 0) return null;
      if (exact.length !== 1) throw new Error("ambiguous bucket identity");
      const identity = `${id} created ${exact[0]?.CreationDate.toISOString()}`;
      if (approval && id === `wardensec-spool-${x.account}-${install}`) {
        // The standing hub denies administrator reads on this bucket. Read its exact ARN through the tagging API
        // for the card. The destructive path rechecks the S3 tag after hub removal.
        const arn = `arn:${partition}:s3:::${id}`;
        const client = await x.signed("tagging", "ResourceGroupsTaggingAPI_20170126", region);
        const { value } = await client.call(
          "GetResources",
          { ResourceARNList: [arn] },
          struct({
            PaginationToken: opt(Text),
            ResourceTagMappingList: req(
              list(struct({ ResourceARN: req(Text), Tags: req(list(struct({ Key: req(Text), Value: req(Text) }))) })),
            ),
          }),
        );
        const row = value.ResourceTagMappingList[0];
        const owners = row?.Tags.filter((tag) => tag.Key === INSTALL);
        if (
          value.PaginationToken ||
          value.ResourceTagMappingList.length !== 1 ||
          row?.ResourceARN !== arn ||
          owners?.length !== 1 ||
          owners[0]?.Value !== install
        )
          throw new Error("spool ownership was not proved");
        return identity;
      }
      const tags = await x.admin.call(
        "s3",
        "GetBucketTagging",
        { Bucket: id, ExpectedBucketOwner: x.account },
        z.object({ TagSet: Tags }),
        at,
      );
      const owner = tags.TagSet.filter((t) => t.Key === INSTALL);
      if (owner.length !== 1 || owner[0]?.Value !== install) throw new Error("bucket ownership was not proved");
      return identity;
    } catch (e) {
      if (e instanceof AwsCallError && e.code === "NoSuchBucket") return null;
      throw e;
    }
  }
  if (kind === "AWS::ECR::Repository") {
    const arn = `arn:${partition}:ecr:${region}:${x.account}:repository/${id}`;
    try {
      const live = await x.admin.call(
        "ecr",
        "DescribeRepositories",
        {
          registryId: x.account,
          repositoryNames: [id],
        },
        z.object({ repositories: z.array(Repository), nextToken: z.string().optional() }),
        at,
      );
      const repository = live.repositories[0];
      if (
        live.nextToken ||
        live.repositories.length !== 1 ||
        repository?.registryId !== x.account ||
        repository.repositoryName !== id ||
        repository.repositoryArn !== arn
      )
        throw new Error("unverified repository identity");
      const { tags } = await x.admin.call(
        "ecr",
        "ListTagsForResource",
        { resourceArn: arn },
        z.object({
          tags: z.array(z.object({ Key: z.string(), Value: z.string() })).optional(),
        }),
        at,
      );
      const owners = (tags ?? []).filter((tag) => tag.Key === INSTALL);
      if (owners.length !== 1 || owners[0]?.Value !== install) throw new Error("repository ownership was not proved");
      return `${arn} created ${repository.createdAt.toISOString()}`;
    } catch (e) {
      if (e instanceof AwsCallError && e.code === "RepositoryNotFoundException") return null;
      throw e;
    }
  }
  if (kind === "AWS::Logs::LogGroup") {
    const logs = await x.signed("logs", "Logs_20140328", region);
    const arn = `arn:${partition}:logs:${region}:${x.account}:log-group:${id}`;
    const tokens = new Set<string>();
    let next: string | undefined;
    let created: number | undefined;
    let complete = false;
    for (let page = 0; page < 50; page++) {
      const { value } = await logs.call(
        "DescribeLogGroups",
        {
          logGroupNamePrefix: id,
          ...(next ? { nextToken: next } : {}),
        },
        LogGroups,
      );
      for (const group of value.logGroups) {
        if (group.logGroupName !== id) continue;
        if (created !== undefined || (group.logGroupArn ?? group.arn?.replace(/:\*$/, "")) !== arn)
          throw new Error("unverified log group listing");
        created = group.creationTime;
      }
      next = value.nextToken ?? undefined;
      if (!next) {
        complete = true;
        break;
      }
      if (tokens.has(next)) break;
      tokens.add(next);
    }
    if (!complete) throw new Error("incomplete log group listing");
    if (created === undefined) return null;
    const got = await logs.call("ListTagsForResource", { resourceArn: arn }, struct({ tags: req(doc()) }));
    if (
      typeof got.value.tags !== "object" ||
      got.value.tags === null ||
      Reflect.get(got.value.tags, INSTALL) !== install
    )
      throw new Error("log group ownership was not proved");
    if (!Number.isSafeInteger(created) || created <= 0) throw new Error("unreadable log creation time");
    return `${arn} created ${created}`;
  }
  const kms = await x.signed("kms", "TrentService", region);
  const { value: key } = await kms.call("DescribeKey", { KeyId: id }, KeyInfo).catch((error: unknown) => {
    if (error instanceof AwsError && error.code === "NotFoundException") return { value: null };
    throw error;
  });
  if (key === null) return null;
  const { KeyId, Arn } = key.KeyMetadata;
  if (scopedKmsKeyArn({ ...at, account: x.account, partition }, KeyId) !== Arn)
    throw Object.assign(new Error("key identity was not proved"), { name: "KmsKeyIdentityUnproved" });
  const { value: tags } = await kms.call("ListResourceTags", { KeyId }, KeyTags);
  const owner = tags.Tags.filter((t) => t.TagKey === INSTALL);
  if (tags.Truncated || owner.length !== 1 || owner[0]?.TagValue !== install)
    throw Object.assign(new Error("key ownership was not proved"), { name: "KmsKeyOwnershipUnproved" });
  return Arn;
}

const EntityName = z.string().regex(/^[A-Za-z0-9_+=,.@-]{1,128}$/);
const Policy = z.object({
  Policy: z.object({
    Arn: z.string(),
    PolicyId: z.string().regex(/^ANPA[A-Z0-9]+$/),
    AttachmentCount: z.number().int().nonnegative(),
    PermissionsBoundaryUsageCount: z.number().int().nonnegative(),
  }),
});
const Entities = z.object({
  PolicyRoles: z.array(z.object({ RoleName: EntityName })).optional(),
  PolicyUsers: z.array(z.object({ UserName: EntityName })).optional(),
  PolicyGroups: z.array(z.object({ GroupName: EntityName })).optional(),
});

async function readFencePolicy(aws: AwsCaller, arn: string) {
  try {
    const { Policy: policy } = await aws.call("iam", "GetPolicy", { PolicyArn: arn }, Policy);
    if (policy.Arn !== arn) throw new Error("the policy ARN changed");
    return policy;
  } catch (e) {
    if (e instanceof AwsCallError && (e.code === "NoSuchEntity" || e.code === "NoSuchEntityException")) return null;
    throw e;
  }
}

async function listFenceEntities(
  aws: AwsCaller,
  arn: string,
  usage: "PermissionsPolicy" | "PermissionsBoundary",
): Promise<Set<string>> {
  const names = new Set<string>();
  const pages = await callAllPages(
    aws,
    "iam",
    "ListEntitiesForPolicy",
    { PolicyArn: arn, PolicyUsageFilter: usage },
    Entities,
    { maxPages: 1000 },
  );
  for (const page of pages) {
    for (const r of page.PolicyRoles ?? [])
      names.add(`role ${r.RoleName}${usage === "PermissionsBoundary" ? " (permissions boundary)" : ""}`);
    for (const u of page.PolicyUsers ?? [])
      names.add(`user ${u.UserName}${usage === "PermissionsBoundary" ? " (permissions boundary)" : ""}`);
    for (const g of page.PolicyGroups ?? []) names.add(`group ${g.GroupName}`);
  }
  return names;
}

/** Each IAM count covers a separate use. A principal may appear in both. */
export async function readFenceAttachments(aws: AwsCaller, arn: string): Promise<readonly string[] | null> {
  const policy = await readFencePolicy(aws, arn);
  if (policy === null) return null;
  const direct = await listFenceEntities(aws, arn, "PermissionsPolicy");
  const boundaries = await listFenceEntities(aws, arn, "PermissionsBoundary");
  const after = await readFencePolicy(aws, arn);
  if (
    after?.PolicyId !== policy.PolicyId ||
    direct.size !== policy.AttachmentCount ||
    direct.size !== after.AttachmentCount ||
    boundaries.size !== policy.PermissionsBoundaryUsageCount ||
    boundaries.size !== after.PermissionsBoundaryUsageCount
  )
    throw new Error("the policy's attachments changed during the read");
  return [...new Set([...direct, ...boundaries])].sort();
}
