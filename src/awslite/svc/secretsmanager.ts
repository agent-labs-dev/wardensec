import { jsonClient } from "../json.js";
import { type Page, ProtocolInputError } from "../protocol.js";
import { bool, list, opt, req, str, struct, time } from "../shape.js";
import { ARN, checkToken, clientOptions, type ServiceOptions } from "./service.js";

// Secrets Manager (JSON 1.1): ListSecrets, the account-wide list call of the reader role's `Census` statement (R4).
// GetSecretValue of one named secret's string, for the gate's door only (the install's people key): the value is
// returned to the caller and never logged or echoed.

const TARGET = "secretsmanager";

const NAME = /^[A-Za-z0-9/_+=.@-]{1,512}$/;

export interface SecretListEntry {
  readonly arn: string;
  readonly name: string;
  readonly kmsKeyId: string | null;
  readonly rotationEnabled: boolean;
  readonly rotationLambdaArn: string | null;
  readonly lastRotatedDate: Date | null;
  readonly lastChangedDate: Date | null;
  readonly lastAccessedDate: Date | null;
  readonly deletedDate: Date | null;
  readonly createdDate: Date | null;
  readonly owningService: string | null;
  readonly primaryRegion: string | null;
  readonly tags: readonly { readonly key: string; readonly value: string }[];
}

export interface SecretsManagerClient {
  /** The current version's SecretString of one secret, by name. A secret with no string is an error. */
  getSecretString(secretId: string): Promise<string>;
  /** A new version of a secret's string, idempotent under `token` (32 to 64 characters). Answers the version id. */
  putSecretValue(secretId: string, secretString: string, token: string): Promise<{ readonly versionId: string }>;
  listSecrets(
    token: string | null,
    opts?: { readonly includePlannedDeletion?: boolean },
  ): Promise<Page<SecretListEntry>>;
}

export function secretsManagerClient(opts: ServiceOptions): SecretsManagerClient {
  const client = jsonClient({ ...clientOptions("secretsmanager", opts), version: "1.1", targetPrefix: TARGET });

  return {
    async getSecretString(secretId) {
      if (typeof secretId !== "string" || !NAME.test(secretId))
        throw new ProtocolInputError("secretId is a secret name");
      const r = await client.call(
        "GetSecretValue",
        { SecretId: secretId },
        struct({ ARN: opt(str({ pattern: ARN })), SecretString: opt(str({ maxLength: 65_536 })) }),
        { maxResponseBytes: 128 * 1024 },
      );
      if (r.value.SecretString === null || r.value.SecretString === undefined) {
        throw new ProtocolInputError("the secret holds no string");
      }
      return r.value.SecretString;
    },
    async putSecretValue(secretId, secretString, token) {
      if (typeof secretId !== "string" || !NAME.test(secretId))
        throw new ProtocolInputError("secretId is a secret name");
      if (typeof secretString !== "string" || secretString.length > 65_536)
        throw new ProtocolInputError("secretString is at most 65,536 characters");
      if (typeof token !== "string" || !/^[A-Za-z0-9-]{32,64}$/.test(token))
        throw new ProtocolInputError("token is 32 to 64 letters, digits or dashes");
      const r = await client.call(
        "PutSecretValue",
        { SecretId: secretId, ClientRequestToken: token, SecretString: secretString },
        struct({ ARN: opt(str({ pattern: ARN })), VersionId: req(str({ pattern: /^[A-Za-z0-9-]{32,64}$/ })) }),
        { maxResponseBytes: 64 * 1024 },
      );
      return { versionId: r.value.VersionId };
    },
    async listSecrets(token, o = {}) {
      const include = o.includePlannedDeletion ?? true;
      if (typeof include !== "boolean") throw new ProtocolInputError("includePlannedDeletion is true or false");
      const r = await client.call(
        "ListSecrets",
        { IncludePlannedDeletion: include, NextToken: checkToken(token, 4096) },
        struct({
          SecretList: opt(
            list(
              struct({
                ARN: req(str({ pattern: ARN })),
                Name: req(str({ pattern: NAME })),
                KmsKeyId: opt(str({ maxLength: 2048 })),
                RotationEnabled: opt(bool()),
                RotationLambdaARN: opt(str({ pattern: ARN })),
                LastRotatedDate: opt(time()),
                LastChangedDate: opt(time()),
                LastAccessedDate: opt(time()),
                DeletedDate: opt(time()),
                CreatedDate: opt(time()),
                OwningService: opt(str({ maxLength: 128 })),
                PrimaryRegion: opt(str({ maxLength: 64 })),
                Tags: opt(
                  list(struct({ Key: req(str({ maxLength: 128 })), Value: req(str({ maxLength: 256 })) }), {
                    maxItems: 50,
                  }),
                ),
              }),
              { maxItems: 100 },
            ),
          ),
          NextToken: opt(str({ maxLength: 4096 })),
        }),
        { maxResponseBytes: 4 * 1024 * 1024 },
      );
      return {
        items: (r.value.SecretList ?? []).map((s) => ({
          arn: s.ARN,
          name: s.Name,
          kmsKeyId: s.KmsKeyId,
          rotationEnabled: s.RotationEnabled ?? false,
          rotationLambdaArn: s.RotationLambdaARN,
          lastRotatedDate: s.LastRotatedDate,
          lastChangedDate: s.LastChangedDate,
          lastAccessedDate: s.LastAccessedDate,
          deletedDate: s.DeletedDate,
          createdDate: s.CreatedDate,
          owningService: s.OwningService,
          primaryRegion: s.PrimaryRegion,
          tags: (s.Tags ?? []).map((t) => ({ key: t.Key, value: t.Value })),
        })),
        next: r.value.NextToken,
      };
    },
  };
}
