import {
  GetResourcePolicyCommand,
  ListSecretsCommand,
  type SecretsManagerClient,
} from "@aws-sdk/client-secrets-manager";
import { DescribeParametersCommand, type SSMClient } from "@aws-sdk/client-ssm";
import { z } from "zod";
import type { AccountId, IamAction, JsonValue, Region } from "../../model/primitives.js";
import { ReceiptBuilder } from "../receipt.js";
import { absorb, paginate, rawPage } from "./paginate.js";
import type { Listed, ResourcePolicyReads, ServiceSpec } from "./resource-policies.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// Secrets Manager and SSM Parameter Store collector (per region). What leaves is a projection, never the SDK answer,
// and never a value.

export const SECRET_APIS = {
  list: "secretsmanager:ListSecrets",
  policy: "secretsmanager:GetResourcePolicy",
} as const;
export const PARAMETER_APIS = { describe: "ssm:DescribeParameters" } as const;

export const SECRETS_LIST_LIMIT = 100;
export const PARAMETERS_LIST_LIMIT = 50;

// Words that make a name read as a credential, an application token or a recovery secret. Classifications only; the
// name never becomes a label and nothing of the match leaves.
const TOKEN_NAME = /(token|api[_-]?key|bearer|access[_-]?key|client[_-]?secret|auth[_-]?key)/i;
const RECOVERY_NAME =
  /(mnemonic|seed[_-]?phrase|recovery|backup[_-]?codes?|private[_-]?key|keystore|passphrase|master[_-]?key)/i;
const SECRET_NAME = /(secret|passw(or)?d|passwd|signing[_-]?key|credential)/i;
export interface NameClass {
  SecretNamed: boolean;
  TokenNamed: boolean;
  RecoveryNamed: boolean;
}
export function classifyName(name: string): NameClass {
  const token = TOKEN_NAME.test(name);
  const recovery = RECOVERY_NAME.test(name);
  return { SecretNamed: token || recovery || SECRET_NAME.test(name), TokenNamed: token, RecoveryNamed: recovery };
}

// A parameter whose last segment ends in one of these holds where a secret is or how one is handled, not the secret.
const SETTING_SEGMENT = /[-_](arn|id|url|ttl|days|region|path|name|mode|count)$/i;
// Two ids are credentials themselves: an access key id, and the secret id a vault takes as a password.
const CREDENTIAL_ID_SEGMENT = /(access[_-]?key|secret)[_-]?id$/i;
// A parameter's class. The words of such a last segment do not count; those of the path above it still do, so a value
// kept under a path of secrets is judged as before, and so is a secret kept under a path that ends in a setting word.
export function classifyParameterName(name: string): NameClass {
  const cut = name.lastIndexOf("/") + 1;
  const last = name.slice(cut);
  return classifyName(SETTING_SEGMENT.test(last) && !CREDENTIAL_ID_SEGMENT.test(last) ? name.slice(0, cut) : name);
}

const opt = z.string().optional();
const loose = <T extends z.ZodRawShape>(shape: T) => z.looseObject(shape);
const when = z.union([z.date(), z.string()]).optional();

const iso = (v: Date | string | undefined): string | undefined => {
  if (v === undefined) return undefined;
  const d = v instanceof Date ? v : new Date(v);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
};
const nonEmpty = (v: string | undefined): v is string => typeof v === "string" && v !== "";
const set = (o: Record<string, JsonValue>, k: string, v: JsonValue | undefined): void => {
  if (v !== undefined) o[k] = v;
};
const KEY_ARN = /^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key\/[0-9a-zA-Z-]+$/;
const LAMBDA_ARN = /^arn:aws[a-z-]*:lambda:[a-z0-9-]+:\d{12}:function:[A-Za-z0-9_-]+(:[A-Za-z0-9_$-]+)?$/;
// The AWS-managed default keys: an alias of the service's own name, or none. Anything else is the customer's key.
const DEFAULT_KEYS = new Set(["alias/aws/secretsmanager", "alias/aws/ssm"]);
const keyFacts = (keyId: string | undefined): { custom: boolean; arn?: string } => {
  if (!nonEmpty(keyId) || DEFAULT_KEYS.has(keyId)) return { custom: false };
  return KEY_ARN.test(keyId) ? { custom: true, arn: keyId } : { custom: true };
};

// ---- Secrets Manager ----

const Secrets = loose({
  SecretList: z
    .array(
      loose({
        ARN: opt,
        Name: opt,
        KmsKeyId: opt,
        RotationEnabled: z.boolean().optional(),
        RotationLambdaARN: opt,
        RotationRules: loose({ AutomaticallyAfterDays: z.number().int().optional() }).optional(),
        LastRotatedDate: when,
        LastChangedDate: when,
        LastAccessedDate: when,
        CreatedDate: when,
        OwningService: opt,
        PrimaryRegion: opt,
      }),
    )
    .optional(),
  NextToken: opt,
});
const SecretPolicy = loose({ ResourcePolicy: opt });

function listedSecrets(out: unknown): { items: Listed[]; next: string | undefined } {
  const o = Secrets.parse(out);
  const items = (o.SecretList ?? []).flatMap((s): Listed[] => {
    if (!nonEmpty(s.ARN) || !nonEmpty(s.Name)) return [];
    const key = keyFacts(s.KmsKeyId);
    const fields: Record<string, JsonValue> = { ...classifyName(s.Name), CustomKey: key.custom };
    set(fields, "KmsKeyArn", key.arn);
    fields.RotationEnabled = s.RotationEnabled === true;
    set(fields, "RotationDays", s.RotationRules?.AutomaticallyAfterDays);
    set(
      fields,
      "RotationLambdaArn",
      nonEmpty(s.RotationLambdaARN) && LAMBDA_ARN.test(s.RotationLambdaARN) ? s.RotationLambdaARN : undefined,
    );
    set(fields, "LastRotatedDate", iso(s.LastRotatedDate));
    set(fields, "LastChangedDate", iso(s.LastChangedDate));
    set(fields, "LastAccessedDate", iso(s.LastAccessedDate));
    set(fields, "CreatedDate", iso(s.CreatedDate));
    if (nonEmpty(s.OwningService)) fields.ServiceManaged = true;
    if (nonEmpty(s.PrimaryRegion)) fields.Replica = true;
    return [{ arn: s.ARN, target: s.ARN, name: s.Name, fields }];
  });
  return { items, next: o.NextToken };
}

export const SECRETS_POLICY_SPEC: ServiceSpec = {
  collector: "secretsmanager",
  subject: "secrets",
  list: {
    api: SECRET_APIS.list,
    action: SECRET_APIS.list as IamAction,
    request: { MaxResults: SECRETS_LIST_LIMIT },
  },
  policy: { api: SECRET_APIS.policy, action: SECRET_APIS.policy as IamAction, request: {} },
  listed: listedSecrets,
  // A secret with no resource policy answers without the field; it is not an error.
  policyOf: (out) => {
    const p = SecretPolicy.parse(out).ResourcePolicy;
    return nonEmpty(p) ? p : null;
  },
  absentCodes: new Set(),
};

// The page bodies for raw ListSecrets entries and the no-policy answer for each, for a caller that builds pages without
// a client (the self-play estate): the same projection the resource-policy collector puts on every page.
export function projectionOfSecrets(secrets: readonly unknown[]): {
  list: Record<string, JsonValue>;
  policies: Record<string, JsonValue>[];
} {
  const items = listedSecrets({ SecretList: secrets }).items;
  return {
    list: { Resources: items.map((i) => ({ Arn: i.arn, Name: i.name, ...i.fields })) },
    policies: items.map((i) => ({ Arn: i.arn, PolicyAbsent: true })),
  };
}

export function secretPolicyReadsFrom(client: SecretsManagerClient): ResourcePolicyReads {
  return {
    list: (token) =>
      client.send(
        new ListSecretsCommand({ MaxResults: SECRETS_LIST_LIMIT, NextToken: token, IncludePlannedDeletion: false }),
      ),
    policy: (secretId) => client.send(new GetResourcePolicyCommand({ SecretId: secretId })),
  };
}

// ---- SSM Parameter Store ----

export interface ParameterReads {
  describeParameters(nextToken?: string): Promise<unknown>;
}

export interface ParameterClientFactory {
  // null: this build or route has no SSM client; the scope is not read and leaves no receipt.
  parameters(account: AccountId, region: Region): ParameterReads | null;
}

export interface ParameterDeps {
  clients: ParameterClientFactory;
}

export interface ParameterCounts {
  parameters: number;
}

export interface ParameterResult extends CollectorResult {
  counts: ParameterCounts;
}

export function parameterReadsFrom(client: SSMClient): ParameterReads {
  return {
    describeParameters: (token) =>
      client.send(new DescribeParametersCommand({ MaxResults: PARAMETERS_LIST_LIMIT, NextToken: token })),
  };
}

const PARAMETER_TYPES = ["String", "StringList", "SecureString"] as const;
const TIERS = ["Standard", "Advanced", "Intelligent-Tiering"] as const;
const DATA_TYPES = ["text", "aws:ec2:image"] as const;
const oneOf = <const T extends readonly string[]>(list: T, v: string | undefined): T[number] | undefined =>
  v !== undefined && (list as readonly string[]).includes(v) ? (v as T[number]) : undefined;

const Parameters = loose({
  Parameters: z
    .array(
      loose({
        Name: opt,
        ARN: opt,
        Type: opt,
        KeyId: opt,
        Tier: opt,
        DataType: opt,
        LastModifiedDate: when,
        LastModifiedUser: opt,
        Policies: z.array(loose({ PolicyType: opt })).optional(),
      }),
    )
    .optional(),
  NextToken: opt,
});
type Parameters = z.infer<typeof Parameters>;

const partitionOf = (region: string): string =>
  region.startsWith("cn-") ? "aws-cn" : region.startsWith("us-gov-") ? "aws-us-gov" : "aws";
const IAM_ARN = /^arn:aws[a-z-]*:iam::\d{12}:(user|role)\/[\w+=,.@/-]+$/;
const SSM_ARN = /^arn:aws[a-z-]*:ssm:[a-z0-9-]+:\d{12}:parameter\/\S+$/;

function parameterBody(p: NonNullable<Parameters["Parameters"]>[number], where: { account: string; region: string }) {
  const name = p.Name;
  if (!nonEmpty(name)) return undefined;
  // DescribeParameters names the ARN on current endpoints; otherwise it is built from the scope and the name.
  const arn =
    nonEmpty(p.ARN) && SSM_ARN.test(p.ARN)
      ? p.ARN
      : `arn:${partitionOf(where.region)}:ssm:${where.region}:${where.account}:parameter${name.startsWith("/") ? name : `/${name}`}`;
  const type = oneOf(PARAMETER_TYPES, p.Type);
  // A SecureString with no KeyId is under the default key; a String has no key at all.
  const key = type === "SecureString" ? keyFacts(p.KeyId) : { custom: false };
  const body: Record<string, JsonValue> = { Arn: arn, Name: name };
  set(body, "Type", type);
  set(body, "Tier", oneOf(TIERS, p.Tier));
  set(body, "DataType", oneOf(DATA_TYPES, p.DataType));
  Object.assign(body, classifyParameterName(name));
  body.CustomKey = key.custom;
  set(body, "KmsKeyArn", "arn" in key ? key.arn : undefined);
  body.HasExpiration = (p.Policies ?? []).some((x) => x.PolicyType === "Expiration");
  set(body, "LastModifiedDate", iso(p.LastModifiedDate));
  set(
    body,
    "LastModifiedUser",
    nonEmpty(p.LastModifiedUser) && IAM_ARN.test(p.LastModifiedUser) ? p.LastModifiedUser : undefined,
  );
  return body;
}

function parametersBody(o: Parameters, where: { account: string; region: string }): Record<string, JsonValue> {
  return { Parameters: (o.Parameters ?? []).flatMap((p) => parameterBody(p, where) ?? []) };
}

// The page body for raw SDK answers, for a caller that builds pages without a client (the self-play estate): the same
// projection the collector puts on every page.
export function projectionOfParameters(
  parameters: readonly unknown[],
  where: { account: string; region: string },
): Record<string, JsonValue> {
  return parametersBody(Parameters.parse({ Parameters: parameters }), where);
}

export async function collectParameters(
  ctx: ScopeContext,
  deps: ParameterDeps,
  sink: PageSink,
): Promise<ParameterResult> {
  if (ctx.region === "global")
    throw new RangeError("the parameter collector runs per region, never on the global scope");
  const region: Region = ctx.region;
  const reads = deps.clients.parameters(ctx.account, region);
  if (reads === null) throw new RangeError("the parameter collector was given no client for this scope");
  const receipt = new ReceiptBuilder("ssm-parameters", { account: ctx.account, region }, ctx.clock);
  const where = { account: ctx.account, region };
  const counts: ParameterCounts = { parameters: 0 };
  const request = { MaxResults: PARAMETERS_LIST_LIMIT };
  const outcome = await paginate<Parameters>(
    ctx,
    receipt,
    {
      api: PARAMETER_APIS.describe,
      bucket: `ssm-parameters/${ctx.account}/${region}`,
      request,
      send: async (token) => Parameters.parse(await reads.describeParameters(token)),
      nextToken: (o) => o.NextToken,
      items: (o) => o.Parameters?.length ?? 0,
      body: (o) => parametersBody(o, where),
    },
    async (env) => {
      counts.parameters += env.items;
      await sink(rawPage("ssm-parameters", ctx, { api: PARAMETER_APIS.describe, request }, env));
    },
  );
  absorb(receipt, outcome, { primary: true, action: PARAMETER_APIS.describe });
  return { receipt: receipt.finish(), counts };
}
