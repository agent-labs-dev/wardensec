import { AwsError, safeRequestId } from "../http.js";
import { ProtocolInputError } from "../protocol.js";
import { type QueryInput, queryClient } from "../query.js";
import { int, opt, req, str, struct, time } from "../shape.js";
import type { Credentials } from "../sigv4.js";
import { ARN, checkPattern, checkText, checkWhole, clientOptions, type ServiceOptions, utf8Bytes } from "./service.js";

// STS: who am I, and what time does AWS say it is (GetCallerIdentity); and a role session (AssumeRole).
// GetCallerIdentity is the Witness's trusted clock (step 1): `now` is the reply's Date header, never the local clock.

const VERSION = "2011-06-15";

const ACCOUNT = /^\d{12}$/;
const USER_ID = /^[\x21-\x7e]{1,256}$/;
// AWS's own patterns for these fields.
const SESSION_NAME = /^[\w+=,.@-]{2,64}$/;
const SOURCE_IDENTITY = /^[\w+=,.@-]{2,64}$/;
const EXTERNAL_ID = /^[\w+=,.@:/-]{2,1224}$/;
const TAG_KEY = /^[\p{L}\p{Z}\p{N}_.:/=+\-@]{1,128}$/u;
const TAG_VALUE = /^[\p{L}\p{Z}\p{N}_.:/=+\-@]{0,256}$/u;
const ACCESS_KEY_ID = /^[A-Z0-9]{16,128}$/;
const SECRET = /^[\x21-\x7e]{16,256}$/;
const TOKEN = /^[\x21-\x7e]{16,32768}$/;
const ASSUMED_ROLE_ID = /^[\w+=,.@:-]{2,193}$/;

export interface CallerIdentity {
  readonly account: string;
  readonly arn: string;
  readonly userId: string;
  // The reply's Date header: trusted time.
  readonly date: Date;
}

export interface SessionTag {
  readonly key: string;
  readonly value: string;
}

export interface AssumeRoleInput {
  readonly roleArn: string;
  readonly roleSessionName: string;
  readonly sourceIdentity?: string | undefined;
  readonly externalId?: string | undefined;
  // 900 to 43,200 seconds; AWS's default (3,600) when left out.
  readonly durationSeconds?: number | undefined;
  // An inline session policy, as JSON text. It can only narrow what the role allows.
  readonly policy?: string | undefined;
  readonly policyArns?: readonly string[] | undefined;
  readonly tags?: readonly SessionTag[] | undefined;
  readonly transitiveTagKeys?: readonly string[] | undefined;
}

export interface SessionCredentials extends Credentials {
  readonly sessionToken: string;
  readonly expiration: Date;
}

export interface AssumedRole {
  readonly credentials: SessionCredentials;
  readonly assumedRoleArn: string;
  readonly assumedRoleId: string;
  // What AWS recorded as the session's source identity, or null when it recorded none.
  readonly sourceIdentity: string | null;
  readonly packedPolicySize: number | null;
  readonly date: Date | null;
}

export interface StsClient {
  getCallerIdentity(): Promise<CallerIdentity>;
  assumeRole(input: AssumeRoleInput): Promise<AssumedRole>;
}

const CALLER_IDENTITY = struct({
  Account: req(str({ pattern: ACCOUNT })),
  Arn: req(str({ pattern: ARN })),
  UserId: req(str({ pattern: USER_ID })),
});

const ASSUME_ROLE = struct({
  Credentials: req(
    struct({
      AccessKeyId: req(str({ pattern: ACCESS_KEY_ID })),
      SecretAccessKey: req(str({ pattern: SECRET })),
      SessionToken: req(str({ pattern: TOKEN, maxLength: 32768 })),
      Expiration: req(time()),
    }),
  ),
  AssumedRoleUser: req(
    struct({
      Arn: req(str({ pattern: ARN })),
      AssumedRoleId: req(str({ pattern: ASSUMED_ROLE_ID })),
    }),
  ),
  PackedPolicySize: opt(int()),
  SourceIdentity: opt(str({ pattern: SOURCE_IDENTITY })),
});

function assumeRoleInput(i: AssumeRoleInput): QueryInput {
  checkPattern(i.roleArn, ARN, "role ARN");
  checkPattern(i.roleSessionName, SESSION_NAME, "role session name");
  if (i.sourceIdentity !== undefined) checkPattern(i.sourceIdentity, SOURCE_IDENTITY, "source identity");
  if (i.externalId !== undefined) checkPattern(i.externalId, EXTERNAL_ID, "external id");
  if (i.durationSeconds !== undefined) checkWhole(i.durationSeconds, 900, 43_200, "session duration");
  if (i.policy !== undefined) {
    checkText(i.policy, "session policy", { max: 2048 * 4 });
    if (utf8Bytes(i.policy) > 2048 * 4) throw new ProtocolInputError("session policy is too long");
  }
  const policyArns = i.policyArns ?? [];
  if (policyArns.length > 10) throw new ProtocolInputError("more than 10 policy ARNs");
  for (const a of policyArns) checkPattern(a, ARN, "policy ARN");
  const tags = i.tags ?? [];
  if (tags.length > 50) throw new ProtocolInputError("more than 50 session tags");
  const keys = new Set<string>();
  for (const t of tags) {
    checkPattern(t.key, TAG_KEY, "session tag key");
    checkPattern(t.value, TAG_VALUE, "session tag value");
    // Tag keys are case-insensitive to AWS; two that differ only by case are one key named twice.
    const k = t.key.toLowerCase();
    if (keys.has(k)) throw new ProtocolInputError("a session tag key is named twice");
    keys.add(k);
  }
  const transitive = i.transitiveTagKeys ?? [];
  for (const k of transitive) {
    checkPattern(k, TAG_KEY, "transitive tag key");
    if (!keys.has(k.toLowerCase())) throw new ProtocolInputError("a transitive tag key names no session tag");
  }
  // In the order the SDK sends them, so the bytes equal its bytes.
  return {
    RoleArn: i.roleArn,
    RoleSessionName: i.roleSessionName,
    PolicyArns: i.policyArns === undefined ? undefined : policyArns.map((arn) => ({ arn })),
    Policy: i.policy,
    DurationSeconds: i.durationSeconds,
    Tags: i.tags === undefined ? undefined : tags.map((t) => ({ Key: t.key, Value: t.value })),
    TransitiveTagKeys: i.transitiveTagKeys,
    ExternalId: i.externalId,
    SourceIdentity: i.sourceIdentity,
  };
}

export function stsClient(opts: ServiceOptions): StsClient {
  const client = queryClient({ ...clientOptions("sts", opts), version: VERSION, flavor: "query" });
  return {
    async getCallerIdentity() {
      const r = await client.call("GetCallerIdentity", {}, CALLER_IDENTITY);
      // Trusted time or nothing: a reply that carries no readable Date is not an answer to this call.
      if (r.date === null) {
        throw new AwsError(
          "sts",
          "GetCallerIdentity",
          "malformed",
          r.status,
          "MissingDate",
          safeRequestId(r.requestId),
        );
      }
      return { account: r.value.Account, arn: r.value.Arn, userId: r.value.UserId, date: r.date };
    },

    async assumeRole(input) {
      const r = await client.call("AssumeRole", assumeRoleInput(input), ASSUME_ROLE);
      const c = r.value.Credentials;
      return {
        credentials: {
          accessKeyId: c.AccessKeyId,
          secretAccessKey: c.SecretAccessKey,
          sessionToken: c.SessionToken,
          expiration: c.Expiration,
        },
        assumedRoleArn: r.value.AssumedRoleUser.Arn,
        assumedRoleId: r.value.AssumedRoleUser.AssumedRoleId,
        sourceIdentity: r.value.SourceIdentity,
        packedPolicySize: r.value.PackedPolicySize,
        date: r.date,
      };
    },
  };
}
