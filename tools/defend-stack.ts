// The Defend hub stack's constants that live outside the template: what the verifier's code calls
// with its own role, and the CodeSha256 form setup act A17 fills from the adopted release.

/** The verifier's zip (tools/build-lambda.ts BUNDLE_ENTRIES.verifier). */
export const VERIFIER_ZIP = "wardensec-verifier.zip";

export const VERIFIER_ROLE_ACTIONS = Object.freeze([
  // Assume the two Defend roles in exactly one mode per call.
  "sts:AssumeRole",
  "sts:TagSession",
  "sts:SetSourceIdentity",
  // The state bucket's prefixes of 3.3 and the authority bucket, every read by version.
  "s3:GetObject",
  "s3:GetObjectVersion",
  "s3:ListBucketVersions",
  "s3:PutObject",
  // The intake's index and the lane's objects by key, under three prefixes only.
  "s3:ListBucket",
  // the hub read-only role's tags, which carry the authority commitments and A17's readback.
  "iam:ListRoleTags",
  // The echo of the ledger on /wardensec/ledger-defend.
  "logs:CreateLogStream",
  "logs:PutLogEvents",
  // The four confirmation words, by GenerateMac under the confirm key.
  "kms:GenerateMac",
  // The trail queue and the intake queue.
  "sqs:ReceiveMessage",
  "sqs:DeleteMessage",
  // The verifier's own words to wardensec-pager, and the CONFIRM mail to wardensec-defend-confirm.
  "sns:Publish",
  // The confirmation words: GenerateMac under alias/wardensec-defend-confirm.
  "kms:GenerateMac",
  // The three organisation reads of the guard walk, admitted by the delegation policy (S34).
  "organizations:DescribeOrganization",
  "organizations:ListParents",
  "organizations:ListPoliciesForTarget",
] as const);

const HEX64 = /^[0-9a-f]{64}$/;

/** Lambda's CodeSha256: the base64 of the zip's SHA-256. */
export function lambdaCodeSha256(hex: string): string {
  if (!HEX64.test(hex)) throw new Error("not a lower-case hex SHA-256");
  return Buffer.from(hex, "hex").toString("base64");
}
