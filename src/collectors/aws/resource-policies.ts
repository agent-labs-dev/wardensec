import { DescribeRepositoriesCommand, type ECRClient, GetRepositoryPolicyCommand } from "@aws-sdk/client-ecr";
import {
  GetPolicyCommand,
  type LambdaClient,
  ListFunctionsCommand,
  ListFunctionUrlConfigsCommand,
} from "@aws-sdk/client-lambda";
import { GetTopicAttributesCommand, ListTopicsCommand, type SNSClient } from "@aws-sdk/client-sns";
import { z } from "zod";
import { parseUnknown } from "../../json/parse.js";
import type { CollectorId } from "../../model/index.js";
import {
  type AccountId,
  type ApiName,
  type IamAction,
  type JsonValue,
  type KeyedHash,
  type Region,
  sha256Hex,
  type Token,
} from "../../model/primitives.js";
import { ReceiptBuilder } from "../receipt.js";
import { ECR_LIST_LIMIT, ECR_POLICY_SPEC } from "./ecr.js";
import { knownCause } from "./errors.js";
import { jsonReady, pageBytes, pageDigest } from "./json.js";
import {
  absorb,
  absorbSingle,
  callOnce,
  FANOUT_HALTING,
  outsideAllowSet,
  type PageEnvelope,
  paginate,
  type RequestParams,
  rawPage,
  type StopReason,
} from "./paginate.js";
import { SECRETS_POLICY_SPEC } from "./secrets.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// The resource-policy collector: Lambda functions, SQS queues, SNS topics, ECR repositories and AWS Backup vaults, each
// listed and then asked for its own resource policy, so the graph can model `lambda_policy`, `sqs_policy`,
// `sns_policy`, `ecr_policy` and `backup_vault_policy`.

export const RESOURCE_POLICY_SERVICES = ["lambda", "sqs", "sns", "ecr", "backup", "secretsmanager"] as const;
export type PolicyService = (typeof RESOURCE_POLICY_SERVICES)[number];

export const LIST_LIMIT: Readonly<Record<PolicyService, number>> = {
  lambda: 50,
  sqs: 1000,
  sns: 100,
  ecr: ECR_LIST_LIMIT,
  backup: 1000,
  secretsmanager: 100,
};

// The two calls one service needs, over the SDK's own answers; the run's factory builds them from its clients.
export interface ResourcePolicyReads {
  list(token: string | undefined): Promise<unknown>;
  policy(target: string): Promise<unknown>;
  // Lambda alone: a function URL stands on the function or on one of its aliases, and an alias has a policy of its own.
  qualified?: {
    urls(target: string, marker: string | undefined): Promise<unknown>;
    policy(target: string, qualifier: string): Promise<unknown>;
  };
}

// The SDK-backed reads of the three services whose clients the run already binds.
export function lambdaPolicyReadsFrom(client: LambdaClient): ResourcePolicyReads {
  return {
    list: (token) => client.send(new ListFunctionsCommand({ MaxItems: LIST_LIMIT.lambda, Marker: token })),
    policy: (arn) => client.send(new GetPolicyCommand({ FunctionName: arn })),
    qualified: {
      urls: (arn, marker) =>
        client.send(
          new ListFunctionUrlConfigsCommand({ FunctionName: arn, MaxItems: LIST_LIMIT.lambda, Marker: marker }),
        ),
      policy: (arn, qualifier) => client.send(new GetPolicyCommand({ FunctionName: arn, Qualifier: qualifier })),
    },
  };
}

export function snsPolicyReadsFrom(client: SNSClient): ResourcePolicyReads {
  return {
    list: (token) => client.send(new ListTopicsCommand({ NextToken: token })),
    policy: (arn) => client.send(new GetTopicAttributesCommand({ TopicArn: arn })),
  };
}

export function ecrPolicyReadsFrom(client: ECRClient): ResourcePolicyReads {
  return {
    list: (token) => client.send(new DescribeRepositoriesCommand({ maxResults: ECR_LIST_LIMIT, nextToken: token })),
    policy: (name) => client.send(new GetRepositoryPolicyCommand({ repositoryName: name })),
  };
}

export interface ResourcePolicyClientFactory {
  // null: this build or route has no client for the service; it is not read and leaves no receipt, so its mechanism
  // stays `not_read`.
  resourcePolicies(service: PolicyService, account: AccountId, region: Region): ResourcePolicyReads | null;
}

export interface ResourcePolicyDeps {
  clients: ResourcePolicyClientFactory;
  // The run's keyed hasher: a declared gap names its members as the evidence's stable_id_h.
  keyed: (value: string) => KeyedHash;
}

export interface ResourcePolicyCounts {
  listed: number;
  present: number;
  absent: number;
  refused: number;
  unread: number;
}

export interface ServicePolicyResult extends CollectorResult {
  service: PolicyService;
  counts: ResourcePolicyCounts;
}

// One listed resource: the ARN every page carries, the target the policy call takes, and the closed fields.
export interface Listed {
  arn: string;
  target: string;
  name: string;
  fields: Record<string, JsonValue>;
}

export interface ServiceSpec {
  collector: CollectorId;
  // The declared gap's subject (model/evidence.ts DECLARED_SUBJECT_KINDS).
  subject: Token;
  list: { api: ApiName; action: IamAction; request: RequestParams };
  policy: { api: ApiName; action: IamAction; request: RequestParams };
  listed(out: unknown, ctx: ScopeContext): { items: Listed[]; next: string | undefined };
  // The policy text, or null when the answer says the resource has none.
  policyOf(out: unknown): string | null;
  // NotFound codes that mean "no policy" (the rest mean the resource went away between the two calls).
  absentCodes: ReadonlySet<string>;
}

const loose = <T extends z.ZodRawShape>(shape: T) => z.looseObject(shape);
const opt = z.string().optional();

const Functions = loose({
  Functions: z
    .array(loose({ FunctionName: opt, FunctionArn: opt, Role: opt, Runtime: opt, PackageType: opt }))
    .optional(),
  NextMarker: opt,
});
const Queues = loose({ QueueUrls: z.array(z.string()).optional(), NextToken: opt });
const Topics = loose({ Topics: z.array(loose({ TopicArn: opt })).optional(), NextToken: opt });
const Vaults = loose({
  BackupVaultList: z
    .array(loose({ BackupVaultName: opt, BackupVaultArn: opt, Locked: z.boolean().optional() }))
    .optional(),
  NextToken: opt,
});
const PolicyText = loose({ Policy: opt });
const FunctionUrls = loose({
  FunctionUrlConfigs: z.array(loose({ FunctionArn: z.string().min(1) })).optional(),
  NextMarker: opt,
});
const Attributes = loose({ Attributes: z.record(z.string(), z.string()).optional() });

const nonEmpty = (v: string | undefined): v is string => typeof v === "string" && v !== "";
const lastSegment = (arn: string, sep: string): string => arn.slice(arn.lastIndexOf(sep) + 1);

// A queue's ARN from its URL (https://sqs.<region>.<suffix>/<account>/<name>): ListQueues names queues by URL only, and
// the graph keys every resource by its ARN.
const QUEUE_URL =
  /^https:\/\/sqs\.([a-z0-9-]+)\.(amazonaws\.com(?:\.cn)?)\/(\d{12})\/([A-Za-z0-9_-]{1,80}(?:\.fifo)?)$/;
export function queueArnOf(url: string): string | undefined {
  const m = QUEUE_URL.exec(url);
  if (m === null) return undefined;
  const [, region, suffix, account, name] = m as unknown as [string, string, string, string, string];
  const partition = suffix.endsWith(".cn") ? "aws-cn" : region.startsWith("us-gov-") ? "aws-us-gov" : "aws";
  return `arn:${partition}:sqs:${region}:${account}:${name}`;
}

const SPECS: Readonly<Record<PolicyService, ServiceSpec>> = {
  lambda: {
    collector: "lambda",
    subject: "functions",
    list: { api: "lambda:ListFunctions", action: "lambda:ListFunctions", request: { MaxItems: LIST_LIMIT.lambda } },
    policy: { api: "lambda:GetPolicy", action: "lambda:GetPolicy", request: {} },
    listed(out) {
      const o = Functions.parse(out);
      const items = (o.Functions ?? []).flatMap((f): Listed[] => {
        if (!nonEmpty(f.FunctionArn)) return [];
        const fields: Record<string, JsonValue> = {};
        if (nonEmpty(f.Role)) fields.Role = f.Role;
        if (nonEmpty(f.Runtime)) fields.Runtime = f.Runtime;
        if (nonEmpty(f.PackageType)) fields.PackageType = f.PackageType;
        return [
          {
            arn: f.FunctionArn,
            target: f.FunctionArn,
            name: f.FunctionName ?? lastSegment(f.FunctionArn, ":"),
            fields,
          },
        ];
      });
      return { items, next: o.NextMarker };
    },
    policyOf: (out) => PolicyText.parse(out).Policy ?? null,
    absentCodes: new Set(["ResourceNotFoundException"]),
  },
  sqs: {
    collector: "sqs",
    subject: "queues",
    list: { api: "sqs:ListQueues", action: "sqs:ListQueues", request: { MaxResults: LIST_LIMIT.sqs } },
    policy: { api: "sqs:GetQueueAttributes", action: "sqs:GetQueueAttributes", request: {} },
    listed(out) {
      const o = Queues.parse(out);
      const items = (o.QueueUrls ?? []).flatMap((url): Listed[] => {
        const arn = queueArnOf(url);
        return arn === undefined ? [] : [{ arn, target: url, name: lastSegment(arn, ":"), fields: {} }];
      });
      return { items, next: o.NextToken };
    },
    policyOf: (out) => Attributes.parse(out).Attributes?.Policy ?? null,
    absentCodes: new Set(),
  },
  sns: {
    collector: "sns",
    subject: "topics",
    list: { api: "sns:ListTopics", action: "sns:ListTopics", request: {} },
    policy: { api: "sns:GetTopicAttributes", action: "sns:GetTopicAttributes", request: {} },
    listed(out) {
      const o = Topics.parse(out);
      const items = (o.Topics ?? []).flatMap((t): Listed[] =>
        nonEmpty(t.TopicArn)
          ? [{ arn: t.TopicArn, target: t.TopicArn, name: lastSegment(t.TopicArn, ":"), fields: {} }]
          : [],
      );
      return { items, next: o.NextToken };
    },
    policyOf: (out) => Attributes.parse(out).Attributes?.Policy ?? null,
    absentCodes: new Set(),
  },
  ecr: ECR_POLICY_SPEC,
  secretsmanager: SECRETS_POLICY_SPEC,
  backup: {
    collector: "backup",
    subject: "vaults",
    list: {
      api: "backup:ListBackupVaults",
      action: "backup:ListBackupVaults",
      request: { MaxResults: LIST_LIMIT.backup },
    },
    policy: { api: "backup:GetBackupVaultAccessPolicy", action: "backup:GetBackupVaultAccessPolicy", request: {} },
    listed(out) {
      const o = Vaults.parse(out);
      const items = (o.BackupVaultList ?? []).flatMap((v): Listed[] => {
        if (!nonEmpty(v.BackupVaultArn) || !nonEmpty(v.BackupVaultName)) return [];
        const fields: Record<string, JsonValue> = {};
        if (v.Locked !== undefined) fields.Locked = v.Locked;
        return [{ arn: v.BackupVaultArn, target: v.BackupVaultName, name: v.BackupVaultName, fields }];
      });
      return { items, next: o.NextToken };
    },
    policyOf: (out) => PolicyText.parse(out).Policy ?? null,
    absentCodes: new Set(["ResourceNotFoundException"]),
  },
};

export function collectorOf(service: PolicyService): CollectorId {
  return SPECS[service].collector;
}

// The listing page's body: each resource's ARN, name and closed fields; nothing else of the answer.
function listBody(items: readonly Listed[]): JsonValue {
  return { Resources: items.map((i) => ({ Arn: i.arn, Name: i.name, ...i.fields })) };
}

const URLS_API: ApiName = "lambda:ListFunctionUrlConfigs";
const ALIAS = /^[A-Za-z0-9_-]{1,128}$/;
// Lambda's front door refuses an operation it does not know before any policy is read. Function URLs are not offered in
// every Region, and where they are not no function has one.
const NO_SUCH_OPERATION = /unable to determine service\/operation name to be authorized/i;

function readablePolicy(text: string): boolean {
  try {
    const v: unknown = parseUnknown(text);
    return typeof v === "object" && v !== null && "Statement" in v;
  } catch {
    return false;
  }
}

// The policy of each alias a function URL answers on: the function's own policy never shows it, so a URL open to
// everyone through its alias would pass unseen. Whatever could not be read leaves the receipt PARTIAL.
async function collectAliasPolicies(
  ctx: ScopeContext & { region: Region },
  receipt: ReceiptBuilder,
  reads: NonNullable<ResourcePolicyReads["qualified"]>,
  functions: readonly Listed[],
  bucket: string,
  emit: (api: ApiName, request: RequestParams, env: PageEnvelope<unknown>) => Promise<void>,
): Promise<void> {
  const { api, action, request } = SPECS.lambda.policy;
  let offered = true;
  for (const [i, fn] of functions.entries()) {
    const aliases = new Set<string>();
    const urls = await paginate<z.infer<typeof FunctionUrls>>(
      ctx,
      receipt,
      {
        api: URLS_API,
        bucket,
        request: {},
        send: async (marker) => {
          try {
            return FunctionUrls.parse(await reads.urls(fn.target, marker));
          } catch (e) {
            if (!(e instanceof Error) || !NO_SUCH_OPERATION.test(e.message)) throw e;
            offered = false;
            return {};
          }
        },
        nextToken: (o) => o.NextMarker,
        rejectRepeatedTokens: true,
        expectNotFound: true,
        items: () => 0,
        body: (o) => ({ items: o.FunctionUrlConfigs?.length ?? 0 }),
      },
      (env) => {
        for (const { FunctionArn: arn } of env.out.FunctionUrlConfigs ?? []) {
          if (arn === fn.arn) continue;
          const alias = arn.startsWith(`${fn.arn}:`) ? arn.slice(fn.arn.length + 1) : "";
          if (ALIAS.test(alias)) aliases.add(alias);
          else receipt.rejectedRow(URLS_API);
        }
      },
    );
    if (!offered) return;
    // A function deleted since the listing has no URL left to judge.
    if (urls.stop === "NotFound") receipt.error(URLS_API, urls.code ?? "NotFoundException");
    else absorb(receipt, urls, { action: URLS_API as IamAction });
    let stop = urls.stop;
    let own = stop === "AccessDenied" && !outsideAllowSet(urls);
    for (const alias of [...aliases].sort()) {
      if (own || (stop !== undefined && FANOUT_HALTING.has(stop))) break;
      const outcome = await callOnce(ctx, receipt, {
        api,
        bucket,
        request,
        send: async () => PolicyText.parse(await reads.policy(fn.target, alias)),
        items: () => 0,
        expectNotFound: true,
        body: (o) => ({ Arn: fn.arn, Alias: alias, ...(o.Policy === undefined ? {} : { Policy: o.Policy }) }),
      });
      if (outcome.ok) {
        const text = outcome.env.out.Policy;
        if (text === undefined) continue;
        if (readablePolicy(text)) await emit(api, request, outcome.env);
        else receipt.rejectedRow(api);
        continue;
      }
      // No policy on the alias: nobody is granted anything there.
      if (outcome.stop === "NotFound") continue;
      absorbSingle(receipt, outcome, { action });
      stop = outcome.stop;
      own = stop === "AccessDenied" && !outsideAllowSet(outcome);
    }
    if (own || (stop !== undefined && FANOUT_HALTING.has(stop))) {
      receipt.pagesSkipped(functions.length - i - 1);
      return;
    }
  }
}

async function collectService(
  service: PolicyService,
  ctx: ScopeContext & { region: Region },
  reads: ResourcePolicyReads,
  deps: ResourcePolicyDeps,
  sink: PageSink,
): Promise<ServicePolicyResult> {
  const spec = SPECS[service];
  const receipt = new ReceiptBuilder(spec.collector, { account: ctx.account, region: ctx.region }, ctx.clock);
  const bucket = `${service}/${ctx.account}/${ctx.region}`;
  const counts: ResourcePolicyCounts = { listed: 0, present: 0, absent: 0, refused: 0, unread: 0 };
  const pageNo = new Map<ApiName, number>();
  const emit = async (api: ApiName, request: RequestParams, env: PageEnvelope<unknown>): Promise<void> => {
    const n = (pageNo.get(api) ?? 0) + 1;
    pageNo.set(api, n);
    await sink(rawPage(spec.collector, ctx, { api, request }, { ...env, page: n }));
  };

  // 1. The listing: the primary read; nothing fetched ⇒ FAILED.
  const listed: Listed[] = [];
  const listOutcome = await paginate<{ items: Listed[]; next: string | undefined }>(
    ctx,
    receipt,
    {
      api: spec.list.api,
      bucket,
      request: spec.list.request,
      send: async (token) => spec.listed(await reads.list(token), ctx),
      nextToken: (o) => o.next,
      items: (o) => o.items.length,
      body: (o) => listBody(o.items),
    },
    async (env) => {
      listed.push(...env.out.items);
      await emit(spec.list.api, spec.list.request, env);
    },
  );
  absorb(receipt, listOutcome, { primary: true, action: spec.list.action });
  counts.listed = listed.length;
  if (receipt.isFailed) return { service, receipt: receipt.finish(), counts };
  let halted: StopReason | undefined =
    listOutcome.stop !== undefined && FANOUT_HALTING.has(listOutcome.stop) ? listOutcome.stop : undefined;

  // 2. Each resource's policy, in listing order.
  const refused: string[] = [];
  let ownDenied = false;
  for (const r of listed) {
    if (halted !== undefined || ownDenied) {
      counts.unread += 1;
      continue;
    }
    const outcome = await callOnce(ctx, receipt, {
      api: spec.policy.api,
      bucket,
      request: spec.policy.request,
      send: async () => (await reads.policy(r.target)) as object,
      items: () => 0,
      expectNotFound: true,
      body: (o) => {
        const policy = spec.policyOf(o);
        return policy === null ? { Arn: r.arn, PolicyAbsent: true } : { Arn: r.arn, Policy: policy };
      },
    });
    if (outcome.ok) {
      await emit(spec.policy.api, spec.policy.request, outcome.env);
      const b = outcome.env.body as { PolicyAbsent?: boolean };
      if (b.PolicyAbsent === true) counts.absent += 1;
      else counts.present += 1;
      continue;
    }
    if (outcome.stop === "NotFound") {
      if (outcome.code !== undefined && spec.absentCodes.has(outcome.code)) {
        // AWS's answer is that the resource has no policy: a fact, recorded as one.
        const body = jsonReady({ Arn: r.arn, PolicyAbsent: true });
        await emit(spec.policy.api, spec.policy.request, {
          page: 0,
          out: undefined,
          body,
          response_sha256: pageDigest(body),
          bytes: pageBytes(body),
          items: 0,
        });
        counts.absent += 1;
      } else {
        // The resource went away between the listing and the read.
        receipt.error(spec.policy.api, outcome.code ?? "NotFoundException");
        counts.unread += 1;
      }
      continue;
    }
    counts.unread += 1;
    if (outcome.stop === "AccessDenied" && outsideAllowSet(outcome)) {
      // The estate refused this one resource; the read drained and the resource is named below.
      receipt.error(spec.policy.api, outcome.code ?? "AccessDenied", knownCause(outcome.cause));
      refused.push(r.arn);
      counts.refused += 1;
      counts.unread -= 1;
      continue;
    }
    absorb(
      receipt,
      {
        pages: 0,
        items: 0,
        bytes: 0,
        exhausted: !FANOUT_HALTING.has(outcome.stop),
        stop: outcome.stop,
        ...(outcome.code !== undefined ? { code: outcome.code } : {}),
        ...(outcome.cause !== undefined ? { cause: outcome.cause } : {}),
      },
      { action: spec.policy.action },
    );
    if (FANOUT_HALTING.has(outcome.stop)) halted = outcome.stop;
    if (outcome.stop === "AccessDenied") ownDenied = true;
  }
  if (reads.qualified !== undefined && halted === undefined && !ownDenied)
    await collectAliasPolicies(ctx, receipt, reads.qualified, listed, bucket, emit);
  if (refused.length > 0) {
    const ids = [...refused].sort();
    receipt.declared({
      code: "ResourcePolicyRefusedRead",
      subject: spec.subject,
      counted: ids.length,
      total: listed.length,
      members_hash: sha256Hex(ids.join(",")),
      members: ids.map((id) => deps.keyed(id)),
    });
  }
  return { service, receipt: receipt.finish(), counts };
}

// Every service the factory has a client for, in RESOURCE_POLICY_SERVICES order, in one account × region.
export async function collectResourcePolicies(
  ctx: ScopeContext,
  deps: ResourcePolicyDeps,
  sink: PageSink,
): Promise<ServicePolicyResult[]> {
  if (ctx.region === "global") throw new RangeError("the resource-policy collector runs per region");
  const scoped = { ...ctx, region: ctx.region };
  const out: ServicePolicyResult[] = [];
  for (const service of RESOURCE_POLICY_SERVICES) {
    const reads = deps.clients.resourcePolicies(service, ctx.account, ctx.region);
    if (reads === null) continue;
    out.push(await collectService(service, scoped, reads, deps, sink));
  }
  return out;
}
