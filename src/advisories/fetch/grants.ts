// What the advisory fetch function's code calls: its handler's S3 client methods, each the IAM action it is authorised
// as. tools/lambda-grants.ts holds the function's role to this list, and its handler to these calls, so a new call
// cannot reach AWS without a grant being asked about it.
export const ADVISORIES_ZIP = "wardensec-advisories.zip";
export const ADVISORIES_HANDLER = "src/advisories/fetch/handler.ts";

export const ADVISORIES_METHOD_ACTIONS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  "s3.getObject": ["s3:GetObject"],
  "s3.getObjectAttributes": ["s3:GetObject", "s3:GetObjectAttributes"],
  "s3.putObjectIfAbsent": ["s3:PutObject"],
  "s3.putObjectIfMatch": ["s3:PutObject"],
});

export const ADVISORIES_ROLE_ACTIONS: readonly string[] = Object.freeze(
  [...new Set(Object.values(ADVISORIES_METHOD_ACTIONS).flat())].sort(),
);

// The same zip's second function, wardensec-sbom: the two Inspector calls its handler makes, the delegated
// administrator's role aside (granted only where a member administers Inspector).
export const SBOM_FUNCTION = "wardensec-sbom";
export const SBOM_ROLE_ACTIONS: readonly string[] = Object.freeze([
  "inspector2:CreateSbomExport",
  "inspector2:GetSbomExport",
]);
