import { z } from "zod";
import { type Tri, triAnd, triNot, triOr } from "../../graph/eval.js";
import { type EvidenceRecord, KeyedHash as KeyedHashSchema } from "../../model/index.js";
import { type RuleCtx, stateSnapshot } from "../types.js";
import { actionCovers } from "./glob.js";

// A bucket policy as the normaliser stores it, and what its Allows still reach past its Denies (V-011, V-037).

const Shape = z.looseObject({
  s3_entry: z.string(),
  s3_bucket_h: z.string(),
  s3_key: z.enum(["bucket", "all", "exact", "pattern"]),
});
type S3KeyClass = z.infer<typeof Shape>["s3_key"];
const Condition = z.looseObject({ op: z.string(), key: z.string(), values: z.array(z.unknown()).optional() });
export const PolicyPrincipal = z.looseObject({
  Any: z.boolean().optional(),
  Service: z.array(z.string()).optional(),
  AWS: z
    .array(
      z.looseObject({
        h: KeyedHashSchema,
        kind: z.string().optional(),
        account: z.string().nullable().optional(),
        role_name_h: z.string().optional(),
      }),
    )
    .optional(),
});
export const PolicyStatement = z.looseObject({
  Effect: z.enum(["Allow", "Deny"]).optional(),
  Action: z.array(z.string()).optional(),
  NotAction: z.array(z.string()).optional(),
  Resource: z.array(z.string()).optional(),
  NotResource: z.array(z.string()).optional(),
  ResourceShape: z.array(Shape).optional(),
  NotResourceShape: z.array(Shape).optional(),
  Principal: PolicyPrincipal.optional(),
  NotPrincipal: PolicyPrincipal.optional(),
  Condition: z.array(Condition).optional(),
  // A Deny the normaliser dropped part of: what it lost may have narrowed it.
  incomplete: z.boolean().optional(),
});
export type PolicyStatement = z.infer<typeof PolicyStatement>;
type Statement = PolicyStatement;

// What each action a bucket policy can grant is written against: the bucket, or the objects in it. Every S3 action the
// AWS service reference lists for either.
export const BUCKET_ACTIONS: ReadonlySet<string> = new Set(
  [
    "AllowVendedLogDeliveryForResource",
    "CreateBucket",
    "CreateBucketMetadataTableConfiguration",
    "DeleteBucket",
    "DeleteBucketMetadataTableConfiguration",
    "DeleteBucketPolicy",
    "DeleteBucketWebsite",
    "GetAccelerateConfiguration",
    "GetAnalyticsConfiguration",
    "GetBucketAbac",
    "GetBucketAcl",
    "GetBucketCORS",
    "GetBucketDefaultStorageClass",
    "GetBucketLocation",
    "GetBucketLogging",
    "GetBucketMetadataTableConfiguration",
    "GetBucketNotification",
    "GetBucketObjectLockConfiguration",
    "GetBucketOwnershipControls",
    "GetBucketPolicy",
    "GetBucketPolicyStatus",
    "GetBucketPublicAccessBlock",
    "GetBucketRequestPayment",
    "GetBucketTagging",
    "GetBucketVersioning",
    "GetBucketWebsite",
    "GetEncryptionConfiguration",
    "GetIntelligentTieringConfiguration",
    "GetInventoryConfiguration",
    "GetLifecycleConfiguration",
    "GetMetricsConfiguration",
    "GetReplicationConfiguration",
    "ListBucket",
    "ListBucketMultipartUploads",
    "ListBucketVersions",
    "ListTagsForResource",
    "PauseReplication",
    "PutAccelerateConfiguration",
    "PutAnalyticsConfiguration",
    "PutBucketAbac",
    "PutBucketAcl",
    "PutBucketCORS",
    "PutBucketDefaultStorageClass",
    "PutBucketLogging",
    "PutBucketNotification",
    "PutBucketObjectLockConfiguration",
    "PutBucketOwnershipControls",
    "PutBucketPolicy",
    "PutBucketPublicAccessBlock",
    "PutBucketRequestPayment",
    "PutBucketTagging",
    "PutBucketVersioning",
    "PutBucketWebsite",
    "PutEncryptionConfiguration",
    "PutIntelligentTieringConfiguration",
    "PutInventoryConfiguration",
    "PutLifecycleConfiguration",
    "PutMetricsConfiguration",
    "PutReplicationConfiguration",
    "TagResource",
    "UntagResource",
    "UpdateBucketMetadataAnnotationTableConfiguration",
    "UpdateBucketMetadataInventoryTableConfiguration",
    "UpdateBucketMetadataJournalTableConfiguration",
  ].map((name) => `s3:${name}`),
);
const OBJECT_ACTIONS: ReadonlySet<string> = new Set(
  [
    "AbortMultipartUpload",
    "BypassGovernanceRetention",
    "DeleteObject",
    "DeleteObjectAnnotation",
    "DeleteObjectTagging",
    "DeleteObjectVersion",
    "DeleteObjectVersionAnnotation",
    "DeleteObjectVersionTagging",
    "GetIncompleteUpload",
    "GetObject",
    "GetObjectAcl",
    "GetObjectAnnotation",
    "GetObjectAttributes",
    "GetObjectLegalHold",
    "GetObjectRetention",
    "GetObjectTagging",
    "GetObjectTorrent",
    "GetObjectVersion",
    "GetObjectVersionAcl",
    "GetObjectVersionAnnotation",
    "GetObjectVersionAnnotationForReplication",
    "GetObjectVersionAttributes",
    "GetObjectVersionForReplication",
    "GetObjectVersionTagging",
    "GetObjectVersionTorrent",
    "InitiateReplication",
    "ListMultipartUploadParts",
    "ListObjectAnnotations",
    "ListObjectVersionAnnotations",
    "ObjectOwnerOverrideToBucketOwner",
    "PutObject",
    "PutObjectAcl",
    "PutObjectAnnotation",
    "PutObjectLegalHold",
    "PutObjectRetention",
    "PutObjectTagging",
    "PutObjectVersionAcl",
    "PutObjectVersionAnnotation",
    "PutObjectVersionTagging",
    "ReplicateDelete",
    "ReplicateObject",
    "ReplicateObjectAnnotation",
    "ReplicateTags",
    "RestoreObject",
    "UpdateObjectEncryption",
  ].map((name) => `s3:${name}`),
);

export function includesAction(s: Statement, action: string): boolean {
  if (s.NotAction) return !s.NotAction.some((pattern) => actionCovers(pattern, action));
  return s.Action?.some((pattern) => actionCovers(pattern, action)) ?? false;
}

// A resource entry as stored (normalise/s3-resource.ts): "*", or an S3 ARN's bucket (keyed as the bucket record's
// stable id) and object-key class beside its keyed entry. An entry without a shape is one the store cannot match.
interface Res {
  entry: string;
  bucket?: string;
  key?: S3KeyClass;
}

function resOf(s: Statement, entry: string): Res {
  const shape = [...(s.ResourceShape ?? []), ...(s.NotResourceShape ?? [])].find((x) => x.s3_entry === entry);
  return shape ? { entry, bucket: shape.s3_bucket_h, key: shape.s3_key } : { entry };
}

// A granted resource for one action: Resource "*" in a bucket's own policy is the bucket for a bucket action and every
// object in it for an object action.
export function grantRes(allow: Statement, entry: string, action: string, bucket: string): Res {
  if (entry !== "*" || allow.NotResource) return resOf(allow, entry);
  return { entry, bucket, key: BUCKET_ACTIONS.has(action) ? "bucket" : "all" };
}

// Whether pattern p covers all of resource g, and whether it meets any of it. Two exact resources meet only if equal,
// and one exact object never covers a wildcard grant.
function relation(p: Res, g: Res): { covers: Tri; meets: Tri } {
  if (p.entry === "*" || p.entry === g.entry) return { covers: "yes", meets: "yes" };
  if (p.key === undefined || g.key === undefined) return { covers: "maybe", meets: "maybe" };
  const same = (t: Tri): { covers: Tri; meets: Tri } => ({ covers: t, meets: t });
  if (p.bucket !== g.bucket) return same("no");
  // A bucket is one resource, whether the grant names it or is on "*".
  if (p.key === "bucket" || g.key === "bucket") return same(p.key === g.key ? "yes" : "no");
  if (p.key === "all") return same("yes");
  if (g.key === "all") return { covers: p.key === "exact" ? "no" : "maybe", meets: "yes" };
  if (p.key === "exact") return { covers: "no", meets: g.key === "exact" ? "no" : "maybe" };
  return same("maybe");
}

// Whether a Deny covers all of a grant's resource (full) and whether it denies any of it (part).
export function resourceDeny(allow: Statement, deny: Statement, grant: Res): { full: Tri; part: Tri } {
  // AWS stores no such statement, so what it was meant to cover is not known.
  if (deny.NotResource === undefined && deny.Resource === undefined) return { full: "maybe", part: "maybe" };
  if (allow.NotResource) {
    const full: Tri = deny.Resource?.includes("*")
      ? "yes"
      : deny.NotResource?.every((r) => allow.NotResource?.includes(r))
        ? "yes"
        : "maybe";
    return { full, part: full === "yes" ? "yes" : "maybe" };
  }
  const relations = (deny.NotResource ?? deny.Resource ?? []).map((e) => relation(resOf(deny, e), grant));
  const any = (k: "covers" | "meets"): Tri => relations.reduce<Tri>((r, x) => triOr(r, x[k]), "no");
  // A NotResource Deny applies outside the resources it names.
  return deny.NotResource
    ? { full: triNot(any("meets")), part: triNot(any("covers")) }
    : { full: any("covers"), part: any("meets") };
}

function addresses(allow: Statement, res: Res, action: string, bucket: string): Tri {
  if (allow.NotResource) return allow.NotResource.includes("*") ? "no" : "maybe";
  if (res.entry === "*") return "yes";
  if (res.key === undefined) return "maybe";
  if (res.bucket !== bucket) return "no";
  // One newer than the lists: S3 stores no statement whose resources its actions do not fit.
  if (!BUCKET_ACTIONS.has(action) && !OBJECT_ACTIONS.has(action)) return "maybe";
  return (res.key === "bucket") === BUCKET_ACTIONS.has(action) ? "yes" : "no";
}

// How far an Allow reaches with one action past the Denies, each with whether it applies to the caller.
export function reachOf(
  allow: Statement,
  action: string,
  denies: readonly { deny: Statement; applies: Tri }[],
  bucket: string,
): Tri {
  let reachable: Tri = "no";
  for (const entry of allow.Resource ?? (allow.NotResource ? ["*"] : [])) {
    const res = grantRes(allow, entry, action, bucket);
    const addressed = addresses(allow, res, action, bucket);
    if (addressed === "no") continue;
    let blocked: Tri = "no";
    let partial = 0;
    let open = 0;
    for (const { deny, applies } of denies) {
      if (!includesAction(deny, action)) continue;
      const cover = resourceDeny(allow, deny, res);
      blocked = triOr(blocked, triAnd(applies, cover.full));
      if (triAnd(applies, cover.part) === "no") continue;
      partial++;
      if (!deny.Resource?.every((e) => resOf(deny, e).key === "exact")) open++;
    }
    // Denies that each cover part of the grant may together cover all of it, unless all of them name exact objects:
    // finitely many objects never cover a grant that is not itself one exact object.
    if (blocked === "no" && partial > 1 && open > 0) blocked = "maybe";
    reachable = triOr(reachable, triAnd(addressed, triNot(blocked)));
  }
  return reachable;
}

// An Allow to anyone, or to everyone but the principals it names, under no condition. A condition the store lost part of
// is still there, as an empty list.
const opensToAll = (s: Statement): boolean =>
  s.Effect === "Allow" &&
  s.Condition === undefined &&
  (s.Principal?.Any === true || (s.NotPrincipal !== undefined && !s.NotPrincipal.Any));

// A Deny of plain HTTP or of an old TLS version, which every caller can avoid.
function refusesTransport(c: z.infer<typeof Condition>): boolean {
  const values = c.values ?? [];
  if (values.length === 0) return false;
  const key = c.key.toLowerCase();
  if (key === "aws:securetransport")
    return /^Bool(?:IfExists)?$/.test(c.op) && values.every((v) => v === false || v === "false");
  return (
    key === "s3:tlsversion" && /^NumericLessThan(?:IfExists)?$/.test(c.op) && values.every((v) => Number(v) <= 1.3)
  );
}
// A Deny that cannot take a grant to everyone back: it names whom it refuses, or refuses only a transport.
const sparesThePublic = (s: Statement): boolean =>
  !s.incomplete &&
  (s.Condition?.some(refusesTransport) === true ||
    (s.Principal !== undefined && s.Principal.Any !== true && s.NotPrincipal === undefined));

// Whether some action of a grant to everyone is left whatever the Denies beside it turn out to cover. One no Deny names
// is left as it was.
function opensPast(statements: readonly Statement[], bucket: string): boolean {
  const open = statements.filter(opensToAll);
  const denies = statements
    .filter((s) => s.Effect !== "Allow" && !sparesThePublic(s))
    .map((deny) => ({ deny, applies: "maybe" as const }));
  if (denies.length === 0) return open.length > 0;
  return open.some((allow) => {
    const named = (allow.Action ?? []).filter((a) => !/[*?]/.test(a));
    return [...new Set([...OBJECT_ACTIONS, ...BUCKET_ACTIONS, ...named])].some((action) => {
      if (!includesAction(allow, action)) return false;
      const reach = reachOf(allow, action, denies, bucket);
      return reach === "yes" || (reach === "maybe" && !denies.some(({ deny }) => includesAction(deny, action)));
    });
  });
}

const Bucket = z.looseObject({
  Policy: z.looseObject({ Statement: z.unknown() }).optional(),
  PolicyStatus: z.looseObject({ IsPublic: z.boolean().optional() }).optional(),
});
// AWS's own word, or statements that prove it. A full public access block leaves the word unread, so a Deny is weighed
// here; where AWS says the policy is private, any Deny may be why.
function policyIsPublic(record: EvidenceRecord): boolean {
  const m = Bucket.safeParse(record.material);
  if (!m.success) return false;
  const status = m.data.PolicyStatus?.IsPublic;
  if (status === true) return true;
  // A statement that does not parse may be the Deny that matters.
  const statements = z.array(PolicyStatement).safeParse(m.data.Policy?.Statement).data ?? [];
  if (status === false && statements.some((s) => s.Effect === "Deny")) return false;
  return opensPast(statements, record.resource.stable_id_h);
}

const Blocked = z.looseObject({
  PublicAccessBlockConfiguration: z.looseObject({ RestrictPublicBuckets: z.literal(true) }),
});
// RestrictPublicBuckets, on the bucket or its account, keeps a public policy to AWS services and the owner's account. One
// public statement makes the whole policy public, so a grant to a named outside account beside it is stopped as well.
export function publicPolicyRestricted(ctx: Pick<RuleCtx, "snapshot" | "held">, bucket: EvidenceRecord): boolean {
  const account = stateSnapshot(ctx)
    .byKind("s3.account_pab")
    .filter((r) => r.source.account === bucket.source.account);
  return [bucket, ...account].some((r) => Blocked.safeParse(r.material).success) && policyIsPublic(bucket);
}
