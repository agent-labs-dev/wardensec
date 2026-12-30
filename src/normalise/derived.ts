// Leaves the normaliser derives from a value the same record already carries (an OIDC principal's host_kind, an S3
// resource's shape, a role principal's role name: each a function of the ARN hashed beside it).
const DERIVED_LEAF_KEYS: ReadonlySet<string> = new Set([
  "host_kind",
  "image_registry_h",
  "image_ecr_account",
  "image_pinned",
  "trail_owner_account",
  "s3_entry",
  "s3_bucket_h",
  "s3_key",
  "s3_log_account",
  "every_kind",
  "every_partition",
  "every_account",
  "every_region",
  "some_kind",
  "some_partition",
  "some_account",
  "some_region",
  "self_kind",
  "self_account",
  "self_path",
  "sub_scope",
  "role_name_h",
  // Leaves only where the list is empty.
  "ResourceSome",
  "NotResourceEvery",
]);

// A leaf path ("material.AssumeRolePolicyDocument.Statement[0].Principal.Federated[0].host_kind") whose last key
// is derived.
export function isDerivedLeaf(path: string): boolean {
  const key = /\.([A-Za-z0-9_-]+)$/.exec(path)?.[1];
  return key !== undefined && DERIVED_LEAF_KEYS.has(key);
}
