import { AccessAnalyzerClient, ListAnalyzersCommand, ListFindingsV2Command } from "@aws-sdk/client-accessanalyzer";
import { CloudTrailClient, LookupEventsCommand } from "@aws-sdk/client-cloudtrail";
import {
  ConfigServiceClient,
  DescribeConfigurationRecorderStatusCommand,
  DescribeConfigurationRecordersCommand,
} from "@aws-sdk/client-config-service";
import {
  GetDetectorCommand,
  GetFindingsCommand as GetGuardDutyFindingsCommand,
  GuardDutyClient,
  ListDetectorsCommand,
  ListFindingsCommand as ListGuardDutyFindingsCommand,
} from "@aws-sdk/client-guardduty";
import * as Iam from "@aws-sdk/client-iam";
import {
  BatchGetAccountStatusCommand,
  Inspector2Client,
  ListFindingsCommand as ListInspectorFindingsCommand,
} from "@aws-sdk/client-inspector2";
import { GetFunctionCommand, InvokeCommand, LambdaClient } from "@aws-sdk/client-lambda";
import { AssumeRoleCommand, GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { parseCanonical } from "../../src/authority/kernel/canon.js";
import type { Json } from "../../src/authority/kernel/strictjson.js";
import { s3ClientOf } from "../../src/aws/s3-client.js";
import { AwsError, type Transport } from "../../src/awslite/http.js";
import { queryClient, StackDoesNotExist } from "../../src/awslite/query.js";
import { struct } from "../../src/awslite/shape.js";
import { type Credentials, sign } from "../../src/awslite/sigv4.js";
import { cloudFormationClient } from "../../src/awslite/svc/cloudformation.js";
import { clientOptions } from "../../src/awslite/svc/service.js";
import { readOnlyDefendS3 } from "../../src/cli/defend-store.js";
import { createRequestHandler } from "../../src/net/http.js";
import { isoS } from "../../src/proof/drill/records.js";
import { loadLedger } from "../../src/verifier/ledger.js";
import { DefendStore, LEDGER_PREFIX } from "../../src/verifier/store.js";
import {
  parseAccessAnalyzerFindings,
  parseDetectiveInvestigations,
  parseGuardDutyFindings,
  parseInspectorFindings,
  parseSecurityHubFindings,
} from "./native.js";
import type {
  NativeServiceId,
  NativeServiceSnapshot,
  Read,
  SwarmIamAnswer,
  SwarmObserverPort,
  SwarmRunPorts,
  SwarmSessionPort,
  SwarmStackPort,
  SwarmTrailEvent,
} from "./ports.js";
import { GLOBAL_IAM_REGION, type SwarmNames } from "./render.js";

// Live AWS adapters for the sandbox swarm runner, second-region pre-signed request forwarder, CloudTrail lookup,
// Defend ledger reader, and five AWS native security services. IAM requests sent through the second-region Lambda are
// signed locally with SigV4 using in-memory temporary STS credentials so no secret access key leaves the launching
// process. CloudTrail LookupEvents paginates with a 600 ms inter-page delay to stay within AWS's two-requests-per-
// second account quota. Security Hub and Detective use SigV4 REST-JSON over native fetch without extra packages.

type Ctor = new (input: never) => Iam.$Command<never, never, Iam.IAMClientResolvedConfig>;

const IAM_OPS: Readonly<Record<string, Ctor>> = {
  GetAccountSummary: Iam.GetAccountSummaryCommand as never,
  ListAccountAliases: Iam.ListAccountAliasesCommand as never,
  GetAccountPasswordPolicy: Iam.GetAccountPasswordPolicyCommand as never,
  ListUsers: Iam.ListUsersCommand as never,
  ListRoles: Iam.ListRolesCommand as never,
  ListGroups: Iam.ListGroupsCommand as never,
  ListPolicies: Iam.ListPoliciesCommand as never,
  ListInstanceProfiles: Iam.ListInstanceProfilesCommand as never,
  ListSAMLProviders: Iam.ListSAMLProvidersCommand as never,
  ListOpenIDConnectProviders: Iam.ListOpenIDConnectProvidersCommand as never,
  ListVirtualMFADevices: Iam.ListVirtualMFADevicesCommand as never,
  ListServerCertificates: Iam.ListServerCertificatesCommand as never,
  GetRole: Iam.GetRoleCommand as never,
  ListAttachedRolePolicies: Iam.ListAttachedRolePoliciesCommand as never,
  ListRolePolicies: Iam.ListRolePoliciesCommand as never,
  ListRoleTags: Iam.ListRoleTagsCommand as never,
  GetPolicy: Iam.GetPolicyCommand as never,
  ListPolicyVersions: Iam.ListPolicyVersionsCommand as never,
  ListPolicyTags: Iam.ListPolicyTagsCommand as never,
  ListEntitiesForPolicy: Iam.ListEntitiesForPolicyCommand as never,
  CreateRole: Iam.CreateRoleCommand as never,
  DeleteRole: Iam.DeleteRoleCommand as never,
};

interface SdkError {
  readonly name?: string;
  readonly message?: string;
  readonly $metadata?: { readonly requestId?: string };
}

async function answer(send: () => Promise<unknown>): Promise<SwarmIamAnswer> {
  try {
    const out = (await send()) as Record<string, unknown> & { $metadata?: { readonly requestId?: string } };
    return { ok: true, request_id: out.$metadata?.requestId ?? null, value: out };
  } catch (e) {
    const x = e as SdkError;
    if (typeof x.name !== "string") throw e;
    // SDK and query responses spell the same missing IAM entity differently.
    const code = x.name === "NoSuchEntityException" ? "NoSuchEntity" : x.name;
    return { ok: false, request_id: x.$metadata?.requestId ?? null, code, message: x.message ?? "" };
  }
}

export function encodeIamQueryBody(op: string, params: Readonly<Record<string, unknown>>): string {
  const pairs: [string, string][] = [
    ["Action", op],
    ["Version", "2010-05-08"],
  ];
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null) continue;
    if (k === "Tags" && Array.isArray(v)) {
      v.forEach((tag, idx) => {
        const t = tag as { Key?: string; Value?: string };
        if (typeof t.Key === "string") pairs.push([`Tags.member.${idx + 1}.Key`, t.Key]);
        if (typeof t.Value === "string") pairs.push([`Tags.member.${idx + 1}.Value`, t.Value]);
      });
    } else if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
      pairs.push([k, String(v)]);
    }
  }
  return pairs.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&");
}

function xmlTag(xml: string, tag: string): string | null {
  const m = new RegExp(`<${tag}>([^<]*)</${tag}>`).exec(xml);
  return m?.[1] ?? null;
}

export function parseIamRelayReply(reply: {
  readonly status: number;
  readonly request_id: string | null;
  readonly body: string;
}): SwarmIamAnswer {
  const reqId = reply.request_id ?? xmlTag(reply.body, "RequestId");
  if (reply.status >= 200 && reply.status < 300) {
    const roleArn = xmlTag(reply.body, "Arn");
    return { ok: true, request_id: reqId, value: roleArn === null ? {} : { Role: { Arn: roleArn } } };
  }
  return {
    ok: false,
    request_id: reqId,
    code: xmlTag(reply.body, "Code") ?? `Http${reply.status}`,
    message: xmlTag(reply.body, "Message") ?? reply.body.slice(0, 256),
  };
}

export function dnsSuffixFor(partitionOrRegion: string): string {
  return partitionOrRegion === "aws-cn" || partitionOrRegion.startsWith("cn-") ? "amazonaws.com.cn" : "amazonaws.com";
}

function restErrorType(res: Response, json: Record<string, unknown>): string | null {
  const hdr = res.headers.get("x-amzn-errortype");
  if (typeof hdr === "string" && hdr.trim().length > 0) {
    return hdr.split(":")[0]?.trim() ?? null;
  }
  if (typeof json.code === "string" && json.code.length > 0) return json.code;
  if (typeof json.__type === "string" && json.__type.length > 0) {
    const parts = json.__type.split("#");
    return parts[parts.length - 1] ?? json.__type;
  }
  return null;
}

function restErrorMessage(json: Record<string, unknown>): string {
  const m = json.message ?? json.Message ?? json.raw;
  return typeof m === "string" ? m : "";
}

async function signedRestJson(
  creds: Credentials,
  region: string,
  service: string,
  host: string,
  method: "GET" | "POST",
  path: string,
  body?: Record<string, unknown>,
  fetchFn: typeof fetch = fetch,
): Promise<{ readonly status: number; readonly errorType: string | null; readonly json: Record<string, unknown> }> {
  const payload = body === undefined ? "" : JSON.stringify(body);
  const signed = sign(
    {
      method,
      host,
      path,
      headers: body === undefined ? {} : { "content-type": "application/json" },
      ...(body === undefined ? {} : { body: payload }),
    },
    creds,
    { region, service, at: new Date() },
  );
  const res = await fetchFn(`https://${host}${path}`, {
    method,
    headers: signed.headers,
    ...(body === undefined ? {} : { body: payload }),
  });
  const text = await res.text();
  let parsed: Record<string, unknown> = {};
  if (text.trim().length > 0) {
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      parsed = { raw: text.slice(0, 512) };
    }
  }
  return { status: res.status, errorType: restErrorType(res, parsed), json: parsed };
}

export function createSwarmStackPort(
  names: SwarmNames,
  getCredentials: () => Promise<Credentials>,
  transport?: Transport,
): SwarmStackPort {
  const dnsSuffix = dnsSuffixFor(names.partition);
  const cfnFor = async (region: string) => {
    const credentials = await getCredentials();
    const svc = {
      region,
      credentials: () => credentials,
      dnsSuffix,
      ...(transport === undefined ? {} : { transport }),
    };
    return {
      cfn: cloudFormationClient(svc),
      raw: queryClient({ ...clientOptions("cloudformation", svc), version: "2010-05-15", flavor: "query" }),
    };
  };

  return {
    async createChangeSet(region, name, templateBody, token) {
      const { cfn } = await cfnFor(region);
      const r = await cfn.createChangeSet({
        StackName: name,
        ChangeSetName: token,
        ChangeSetType: "CREATE",
        ClientToken: token,
        Capabilities: ["CAPABILITY_NAMED_IAM"],
        Tags: [],
        Parameters: [],
        Description: `Warden sandbox swarm ${names.run}`,
        IncludeNestedStacks: false,
        TemplateBody: templateBody,
      });
      return { id: r.id, stack_id: r.stackId };
    },
    async describeChangeSet(region, id) {
      const { cfn } = await cfnFor(region);
      for (let i = 0; i < 60; i++) {
        const d = await cfn.describeChangeSet(id, null);
        if (!/PENDING|IN_PROGRESS/.test(d.status)) {
          return {
            status: d.status,
            rows: d.changes.map((c) => ({ logical: c.logicalId, type: c.resourceType, action: c.action })),
          };
        }
        await new Promise((r) => setTimeout(r, 5000));
      }
      return { status: "TIMED_OUT", rows: [] };
    },
    async executeChangeSet(region, id, token) {
      const { cfn } = await cfnFor(region);
      await cfn.executeChangeSet(id, token);
    },
    async deleteChangeSet(region, id) {
      const { cfn } = await cfnFor(region);
      await cfn.deleteChangeSet(id);
    },
    async status(region, stackId) {
      const { cfn } = await cfnFor(region);
      try {
        return (await cfn.describeStacks(stackId, null)).items[0]?.stackStatus ?? null;
      } catch (e) {
        if (
          e instanceof StackDoesNotExist ||
          (e instanceof AwsError && (e.kind === "not_found" || e.code === "StackNotFoundException"))
        ) {
          return null;
        }
        throw e;
      }
    },
    async resources(region, stackId) {
      const out: { logical: string; type: string; physical: string | null }[] = [];
      let token: string | null = null;
      do {
        const { cfn } = await cfnFor(region);
        const page = await cfn.listStackResources(stackId, token);
        for (const x of page.items) {
          out.push({ logical: x.logicalResourceId, type: x.resourceType, physical: x.physicalResourceId });
        }
        token = page.next ?? null;
      } while (token !== null);
      return out;
    },
    async deleteStack(region, stackId, token) {
      const allowedPrefix = region === names.region ? names.stack_id_prefix : names.second_stack_id_prefix;
      if (allowedPrefix === null || !stackId.startsWith(allowedPrefix)) {
        throw new Error("refused deleteStack on non-swarm stack id");
      }
      const { raw } = await cfnFor(region);
      await raw.call("DeleteStack", { StackName: stackId, ClientRequestToken: token }, struct({}));
    },
  };
}

export function awsSwarmPorts(names: SwarmNames, env: NodeJS.ProcessEnv = process.env): SwarmRunPorts {
  const handler = createRequestHandler(env);
  const iam = new Iam.IAMClient({ region: names.region, requestHandler: handler });
  const sts = new STSClient({ region: names.region, requestHandler: handler });
  const lambdaSecond =
    names.second_region === null ? null : new LambdaClient({ region: names.second_region, requestHandler: handler });

  const freshCreds = async (): Promise<Credentials> => {
    const c = await iam.config.credentials();
    return { accessKeyId: c.accessKeyId, secretAccessKey: c.secretAccessKey, sessionToken: c.sessionToken };
  };

  const stack = createSwarmStackPort(names, freshCreds);

  const observer: SwarmObserverPort = {
    async aliases() {
      const out: string[] = [];
      let marker: string | undefined;
      do {
        const page = await iam.send(new Iam.ListAccountAliasesCommand({ Marker: marker }));
        for (const a of page.AccountAliases ?? []) out.push(a);
        marker = page.IsTruncated ? page.Marker : undefined;
      } while (marker !== undefined);
      return out;
    },
    async callerIdentity() {
      const id = await sts.send(new GetCallerIdentityCommand({}));
      if (typeof id.Account !== "string" || typeof id.Arn !== "string") {
        throw new Error("STS GetCallerIdentity returned incomplete identity");
      }
      return { account: id.Account, arn: id.Arn };
    },
    async rolePolicies(name) {
      const list = await answer(() => iam.send(new Iam.ListAttachedRolePoliciesCommand({ RoleName: name })));
      if (!list.ok) return list.code === "NoSuchEntity" ? "gone" : Promise.reject(new Error(list.code));
      const get = await answer(() => iam.send(new Iam.GetRoleCommand({ RoleName: name })));
      if (!get.ok) return get.code === "NoSuchEntity" ? "gone" : Promise.reject(new Error(get.code));
      const role = get.value.Role as { PermissionsBoundary?: { PermissionsBoundaryArn?: string } } | undefined;
      const attached = ((list.value.AttachedPolicies ?? []) as { PolicyArn?: string }[]).map((p) => p.PolicyArn ?? "");
      return { attached, boundary: role?.PermissionsBoundary?.PermissionsBoundaryArn ?? null };
    },
    async roleTrust(name) {
      const a = await answer(() => iam.send(new Iam.GetRoleCommand({ RoleName: name })));
      if (!a.ok) throw new Error(a.code);
      const doc = (a.value.Role as { AssumeRolePolicyDocument?: string } | undefined)?.AssumeRolePolicyDocument ?? "";
      return JSON.parse(decodeURIComponent(doc)) as unknown;
    },
    deleteRole(name) {
      return answer(() => iam.send(new Iam.DeleteRoleCommand({ RoleName: name })));
    },
    async listRoles(pathPrefix) {
      const out: { name: string; arn: string }[] = [];
      let marker: string | undefined;
      do {
        const page = await iam.send(new Iam.ListRolesCommand({ PathPrefix: pathPrefix, Marker: marker }));
        for (const r of page.Roles ?? []) {
          if (r.RoleName && r.Arn) out.push({ name: r.RoleName, arn: r.Arn });
        }
        marker = page.IsTruncated ? page.Marker : undefined;
      } while (marker !== undefined);
      return out;
    },
    async listPolicies(pathPrefix) {
      const out: { name: string; arn: string }[] = [];
      let marker: string | undefined;
      do {
        const page = await iam.send(
          new Iam.ListPoliciesCommand({ Scope: "Local", PathPrefix: pathPrefix, Marker: marker }),
        );
        for (const p of page.Policies ?? []) {
          if (p.PolicyName && p.Arn) out.push({ name: p.PolicyName, arn: p.Arn });
        }
        marker = page.IsTruncated ? page.Marker : undefined;
      } while (marker !== undefined);
      return out;
    },
    async functionExists(region, functionName) {
      const client =
        region === names.second_region && lambdaSecond !== null
          ? lambdaSecond
          : new LambdaClient({ region, requestHandler: handler });
      try {
        await client.send(new GetFunctionCommand({ FunctionName: functionName }));
        return true;
      } catch (e) {
        if ((e as SdkError).name === "ResourceNotFoundException") return false;
        throw e;
      }
    },
  };

  const sessionFromCredentials = (credentials: Credentials, viaSecondPlace: boolean): SwarmSessionPort => {
    if (viaSecondPlace && lambdaSecond !== null) {
      const globalRegion = GLOBAL_IAM_REGION[names.partition] ?? "us-east-1";
      const iamHost =
        names.partition === "aws-cn"
          ? "iam.cn-north-1.amazonaws.com.cn"
          : names.partition === "aws-us-gov"
            ? "iam.us-gov.amazonaws.com"
            : "iam.amazonaws.com";
      return {
        async call(op, params) {
          if (!Object.hasOwn(IAM_OPS, op)) throw new Error(`disallowed swarm IAM op: ${op}`);
          const body = encodeIamQueryBody(op, params);
          const signed = sign(
            {
              method: "POST",
              host: iamHost,
              path: "/",
              headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" },
              body,
            },
            credentials,
            { region: globalRegion, service: "iam", at: new Date() },
          );
          const invoke = await lambdaSecond.send(
            new InvokeCommand({
              FunctionName: names.second_function,
              Payload: Buffer.from(
                JSON.stringify({
                  host: signed.host,
                  method: signed.method,
                  path: signed.path,
                  headers: signed.headers,
                  body,
                }),
              ),
            }),
          );
          const rawText = invoke.Payload ? Buffer.from(invoke.Payload).toString("utf8") : "{}";
          if (invoke.FunctionError) {
            return {
              ok: false,
              request_id: invoke.$metadata.requestId ?? null,
              code: "SecondPlaceError",
              message: rawText.slice(0, 256),
            };
          }
          const reply = JSON.parse(rawText) as { status: number; request_id: string | null; body: string };
          return parseIamRelayReply(reply);
        },
      };
    }

    const client = new Iam.IAMClient({
      region: names.region,
      requestHandler: handler,
      credentials: {
        accessKeyId: credentials.accessKeyId,
        secretAccessKey: credentials.secretAccessKey,
        ...(credentials.sessionToken === undefined ? {} : { sessionToken: credentials.sessionToken }),
      },
    });
    return {
      call(op, params) {
        const C = Object.hasOwn(IAM_OPS, op) ? IAM_OPS[op] : undefined;
        if (C === undefined) throw new Error(`disallowed swarm IAM op: ${op}`);
        return answer(() => client.send(new C(params as never)));
      },
    };
  };

  return {
    clock: {
      now: () => Date.now(),
      sleepUntil: async (targetMs) => {
        const d = targetMs - Date.now();
        if (d > 0) await new Promise((r) => setTimeout(r, d));
      },
    },
    stack,
    observer,
    async assumeCaller(sessionName, durationSeconds = 3600) {
      const bounded = Math.min(3600, Math.max(900, Math.ceil(durationSeconds)));
      const r = await sts.send(
        new AssumeRoleCommand({
          RoleArn: names.caller_role_arn,
          RoleSessionName: sessionName,
          SourceIdentity: names.source_identity,
          DurationSeconds: bounded,
        }),
      );
      const c = r.Credentials;
      if (!c?.AccessKeyId || !c.SecretAccessKey || !c.SessionToken) {
        throw new Error(`AssumeRole returned incomplete credentials for ${sessionName}`);
      }
      const credentials: Credentials = {
        accessKeyId: c.AccessKeyId,
        secretAccessKey: c.SecretAccessKey,
        sessionToken: c.SessionToken,
      };
      return {
        credentials,
        ...(c.Expiration === undefined ? {} : { expires_at: c.Expiration.toISOString() }),
        request_id: r.$metadata.requestId ?? null,
        session: sessionFromCredentials(credentials, false),
      };
    },
    sessionFromCredentials,
  };
}

export function swarmTrailQueries(
  names: SwarmNames,
): readonly [string, { readonly AttributeKey: "EventSource" | "ReadOnly"; readonly AttributeValue: string }][] {
  const globalRegion = GLOBAL_IAM_REGION[names.partition];
  if (globalRegion === undefined) return [];
  const queries: Array<[string, { AttributeKey: "EventSource" | "ReadOnly"; AttributeValue: string }]> = [
    [globalRegion, { AttributeKey: "EventSource", AttributeValue: "iam.amazonaws.com" }],
    [globalRegion, { AttributeKey: "EventSource", AttributeValue: "sts.amazonaws.com" }],
    [names.region, { AttributeKey: "ReadOnly", AttributeValue: "false" }],
  ];
  if (names.region !== globalRegion) {
    queries.push([names.region, { AttributeKey: "EventSource", AttributeValue: "sts.amazonaws.com" }]);
  }
  if (names.second_region !== null && names.second_region !== names.region) {
    queries.push([names.second_region, { AttributeKey: "ReadOnly", AttributeValue: "false" }]);
  }
  return queries;
}

export async function awsSwarmTrail(
  names: SwarmNames,
  fromMs: number,
  toMs: number,
  env: NodeJS.ProcessEnv = process.env,
): Promise<Read<SwarmTrailEvent>> {
  const globalRegion = GLOBAL_IAM_REGION[names.partition];
  if (globalRegion === undefined) return { read_at: null, unread: `unknown partition ${names.partition}` };
  const handler = createRequestHandler(env);
  const queries = swarmTrailQueries(names);
  const byId = new Map<string, SwarmTrailEvent>();
  try {
    for (const [region, attr] of queries) {
      const ct = new CloudTrailClient({ region, requestHandler: handler });
      let nextToken: string | undefined;
      do {
        const page = await ct.send(
          new LookupEventsCommand({
            LookupAttributes: [attr],
            StartTime: new Date(fromMs - 120_000),
            EndTime: new Date(toMs + 120_000),
            MaxResults: 50,
            NextToken: nextToken,
          }),
        );
        for (const ev of page.Events ?? []) {
          if (typeof ev.CloudTrailEvent !== "string") continue;
          const parsed = JSON.parse(ev.CloudTrailEvent) as SwarmTrailEvent;
          if (typeof parsed.eventID === "string") byId.set(parsed.eventID, parsed);
        }
        nextToken = page.NextToken;
        if (nextToken !== undefined) await new Promise((res) => setTimeout(res, 600));
      } while (nextToken !== undefined);
    }
    return { read_at: isoS(Date.now()), items: [...byId.values()] };
  } catch (e) {
    return { read_at: null, unread: e instanceof Error ? e.message : "CloudTrail LookupEvents failed" };
  }
}

export async function awsSwarmDefendLedger(
  region: string,
  bucket: string,
  installId: string,
  env: NodeJS.ProcessEnv = process.env,
): Promise<Read<Json>> {
  const s3 = s3ClientOf({ region, requestHandler: createRequestHandler(env) });
  const store = new DefendStore({ s3: readOnlyDefendS3(s3), bucket, instance: installId });
  try {
    const loaded = await loadLedger(store);
    if (!loaded.ok) return { read_at: null, unread: `Defend ledger: ${loaded.reason}` };
    const scan = await store.scan([LEDGER_PREFIX]);
    if (scan.tampered.length > 0) return { read_at: null, unread: "Defend ledger: tampered" };
    const out: Json[] = [];
    for (const key of scan.keys) {
      const got = await store.read(key);
      if (got.state !== "present") return { read_at: null, unread: `Defend ledger: ${key} ${got.state}` };
      const parsed = parseCanonical(got.text);
      if (!parsed.ok) return { read_at: null, unread: `Defend ledger: ${key} is not canonical JSON` };
      out.push(parsed.value);
    }
    return { read_at: isoS(Date.now()), items: out };
  } catch (e) {
    return { read_at: null, unread: e instanceof Error ? e.message : "Defend ledger unread" };
  } finally {
    s3.destroy();
  }
}

export interface NativeCollectDeps {
  readonly credentials?: () => Promise<Credentials>;
  readonly fetch?: typeof fetch;
  readonly guardduty?: Pick<GuardDutyClient, "send">;
  readonly config?: Pick<ConfigServiceClient, "send">;
  readonly accessanalyzer?: Pick<AccessAnalyzerClient, "send">;
  readonly inspector?: Pick<Inspector2Client, "send">;
}

function formatRestError(op: string, status: number, errorType: string | null, json: Record<string, unknown>): string {
  const msg = restErrorMessage(json);
  const code = errorType === null ? "" : ` (${errorType})`;
  return `${op} HTTP ${status}${code}${msg.length > 0 ? `: ${msg}` : ""}`;
}

function unreadNative(service: NativeServiceId, enabled: boolean | null, error: unknown): NativeServiceSnapshot {
  return {
    service,
    enabled,
    enabled_at: null,
    note: enabled === null ? "unread" : "findings unread",
    read_at: null,
    unread: error instanceof Error ? error.message : String(error),
    findings: [],
  };
}

function isSecurityHubNotSubscribed(status: number, errorType: string | null, json: Record<string, unknown>): boolean {
  return status === 401 && errorType === "InvalidAccessException" && /not subscribed/i.test(restErrorMessage(json));
}

export async function collectNativeServices(
  region: string,
  fromMs?: number,
  env: NodeJS.ProcessEnv = process.env,
  deps: NativeCollectDeps = {},
): Promise<{
  readonly snapshots: readonly NativeServiceSnapshot[];
  readonly raw: Readonly<Record<string, unknown>>;
}> {
  const handler = createRequestHandler(env);
  const dnsSuffix = dnsSuffixFor(region);
  const fetchFn = deps.fetch ?? fetch;
  const creds: Credentials = deps.credentials
    ? await deps.credentials()
    : await (async () => {
        const iam = new Iam.IAMClient({ region, requestHandler: handler });
        const c = await iam.config.credentials();
        return { accessKeyId: c.accessKeyId, secretAccessKey: c.secretAccessKey, sessionToken: c.sessionToken };
      })();
  const now = isoS(Date.now());
  const raw: Record<string, unknown> = {};
  const snapshots: NativeServiceSnapshot[] = [];

  // 1. GuardDuty
  let guardDutyEnabled: boolean | null = null;
  try {
    const gd = deps.guardduty ?? new GuardDutyClient({ region, requestHandler: handler });
    const dets = await gd.send(new ListDetectorsCommand({}));
    const detId = dets.DetectorIds?.[0];
    if (detId === undefined) {
      raw.guardduty = { detectors: [] };
      snapshots.push({
        service: "guardduty",
        enabled: false,
        enabled_at: null,
        note: "no detector",
        read_at: now,
        unread: null,
        findings: [],
      });
    } else {
      const det = await gd.send(new GetDetectorCommand({ DetectorId: detId }));
      if (det.Status !== "ENABLED" && det.Status !== "DISABLED") {
        throw new Error("GuardDuty GetDetector returned no recognized status");
      }
      guardDutyEnabled = det.Status === "ENABLED";
      const ids: string[] = [];
      let nextToken: string | undefined;
      do {
        const page = await gd.send(
          new ListGuardDutyFindingsCommand({ DetectorId: detId, MaxResults: 50, NextToken: nextToken }),
        );
        for (const id of page.FindingIds ?? []) ids.push(id);
        nextToken = page.NextToken;
      } while (nextToken !== undefined);
      const findingsRaw: unknown[] = [];
      for (let i = 0; i < ids.length; i += 50) {
        const got = await gd.send(
          new GetGuardDutyFindingsCommand({ DetectorId: detId, FindingIds: ids.slice(i, i + 50) }),
        );
        for (const f of got.Findings ?? []) findingsRaw.push(f);
      }
      raw.guardduty = { detector_id: detId, status: det.Status, created_at: det.CreatedAt, findings: findingsRaw };
      snapshots.push({
        service: "guardduty",
        enabled: guardDutyEnabled,
        enabled_at: det.CreatedAt ?? null,
        note: `detector ${det.Status ?? "unknown"}`,
        read_at: now,
        unread: null,
        findings: parseGuardDutyFindings(findingsRaw),
      });
    }
  } catch (e) {
    snapshots.push(unreadNative("guardduty", guardDutyEnabled, e));
  }

  // 2. Security Hub + AWS Config check
  let securityHubEnabled: boolean | null = null;
  try {
    let configEnabled: boolean | undefined;
    try {
      const cfg = deps.config ?? new ConfigServiceClient({ region, requestHandler: handler });
      const rec = await cfg.send(new DescribeConfigurationRecordersCommand({}));
      if ((rec.ConfigurationRecorders ?? []).length > 0) {
        const st = await cfg.send(new DescribeConfigurationRecorderStatusCommand({}));
        configEnabled = (st.ConfigurationRecordersStatus ?? []).some((x) => x.recording === true);
      } else {
        configEnabled = false;
      }
    } catch {
      configEnabled = undefined;
    }
    const host = `securityhub.${region}.${dnsSuffix}`;
    const hub = await signedRestJson(creds, region, "securityhub", host, "GET", "/accounts", undefined, fetchFn);
    if (isSecurityHubNotSubscribed(hub.status, hub.errorType, hub.json)) {
      raw.securityhub = { subscribed: false, config_enabled: configEnabled, hub: hub.json };
      snapshots.push({
        service: "securityhub",
        enabled: false,
        enabled_at: null,
        ...(configEnabled === undefined ? {} : { config_enabled: configEnabled }),
        note: "not subscribed",
        read_at: now,
        unread: null,
        findings: [],
      });
    } else if (hub.status >= 300) {
      throw new Error(formatRestError("Security Hub DescribeHub", hub.status, hub.errorType, hub.json));
    } else {
      securityHubEnabled = true;
      const findingsRaw: unknown[] = [];
      let nextToken: string | undefined;
      const filters: Record<string, unknown> = {
        RecordState: [{ Value: "ACTIVE", Comparison: "EQUALS" }],
        ...(fromMs === undefined
          ? {}
          : { UpdatedAt: [{ Start: isoS(fromMs - 3_600_000), End: isoS(Date.now() + 300_000) }] }),
      };
      do {
        const page = await signedRestJson(
          creds,
          region,
          "securityhub",
          host,
          "POST",
          "/findings",
          {
            Filters: filters,
            MaxResults: 100,
            ...(nextToken === undefined ? {} : { NextToken: nextToken }),
          },
          fetchFn,
        );
        if (page.status >= 300) {
          throw new Error(formatRestError("Security Hub GetFindings", page.status, page.errorType, page.json));
        }
        for (const f of (page.json.Findings as unknown[] | undefined) ?? []) findingsRaw.push(f);
        nextToken = typeof page.json.NextToken === "string" ? page.json.NextToken : undefined;
      } while (nextToken !== undefined);
      raw.securityhub = { hub: hub.json, config_enabled: configEnabled, findings: findingsRaw };
      snapshots.push({
        service: "securityhub",
        enabled: true,
        enabled_at: typeof hub.json.SubscribedAt === "string" ? hub.json.SubscribedAt : null,
        ...(configEnabled === undefined ? {} : { config_enabled: configEnabled }),
        note:
          configEnabled === true
            ? "subscribed with Config recording"
            : configEnabled === false
              ? "subscribed with AWS Config off"
              : "subscribed (AWS Config status unread)",
        read_at: now,
        unread: null,
        findings: parseSecurityHubFindings(findingsRaw),
      });
    }
  } catch (e) {
    snapshots.push(unreadNative("securityhub", securityHubEnabled, e));
  }

  // 3. Detective
  let detectiveEnabled: boolean | null = null;
  try {
    const host = `api.detective.${region}.${dnsSuffix}`;
    const graphs = await signedRestJson(
      creds,
      region,
      "detective",
      host,
      "POST",
      "/graphs/list",
      { MaxResults: 50 },
      fetchFn,
    );
    if (graphs.status >= 300) {
      throw new Error(formatRestError("Detective ListGraphs", graphs.status, graphs.errorType, graphs.json));
    }
    const list = (graphs.json.GraphList as { Arn?: string; CreatedTime?: string | Date | number }[] | undefined) ?? [];
    const first = list[0];
    if (first?.Arn === undefined) {
      raw.detective = { graphs: [] };
      snapshots.push({
        service: "detective",
        enabled: false,
        enabled_at: null,
        note: "no graph",
        read_at: now,
        unread: null,
        findings: [],
      });
    } else {
      detectiveEnabled = true;
      const invsRaw: unknown[] = [];
      let nextToken: string | undefined;
      do {
        const page = await signedRestJson(
          creds,
          region,
          "detective",
          host,
          "POST",
          "/investigations/listInvestigations",
          {
            GraphArn: first.Arn,
            MaxResults: 50,
            ...(nextToken === undefined ? {} : { NextToken: nextToken }),
          },
          fetchFn,
        );
        if (page.status >= 300) {
          throw new Error(formatRestError("Detective ListInvestigations", page.status, page.errorType, page.json));
        }
        for (const d of (page.json.InvestigationDetails as unknown[] | undefined) ?? []) invsRaw.push(d);
        nextToken = typeof page.json.NextToken === "string" ? page.json.NextToken : undefined;
      } while (nextToken !== undefined);
      raw.detective = { graph: first, investigations: invsRaw };
      const createdAt =
        first.CreatedTime instanceof Date
          ? first.CreatedTime.toISOString()
          : typeof first.CreatedTime === "number" && Number.isFinite(first.CreatedTime) && first.CreatedTime > 0
            ? new Date(first.CreatedTime < 1e12 ? first.CreatedTime * 1000 : first.CreatedTime).toISOString()
            : typeof first.CreatedTime === "string"
              ? first.CreatedTime
              : null;
      snapshots.push({
        service: "detective",
        enabled: true,
        enabled_at: createdAt,
        note: "graph active",
        read_at: now,
        unread: null,
        findings: parseDetectiveInvestigations(invsRaw),
      });
    }
  } catch (e) {
    snapshots.push(unreadNative("detective", detectiveEnabled, e));
  }

  // 4. IAM Access Analyzer
  let analyzerEnabled: boolean | null = null;
  try {
    const aa = deps.accessanalyzer ?? new AccessAnalyzerClient({ region, requestHandler: handler });
    const analyzers: { arn: string; createdAt?: Date | string; status?: string; type?: string }[] = [];
    let nextToken: string | undefined;
    do {
      const page = await aa.send(new ListAnalyzersCommand({ nextToken }));
      for (const a of page.analyzers ?? []) {
        if (a.arn) analyzers.push({ arn: a.arn, createdAt: a.createdAt, status: a.status, type: a.type });
      }
      nextToken = page.nextToken;
    } while (nextToken !== undefined);
    const active = analyzers.filter((a) => a.status === "ACTIVE");
    if (active.length === 0) {
      raw.accessanalyzer = { analyzers };
      snapshots.push({
        service: "accessanalyzer",
        enabled: false,
        enabled_at: null,
        note: "no active analyzer",
        read_at: now,
        unread: null,
        findings: [],
      });
    } else {
      analyzerEnabled = true;
      const findingsRaw: unknown[] = [];
      for (const a of active) {
        let tok: string | undefined;
        do {
          const page = await aa.send(
            new ListFindingsV2Command({ analyzerArn: a.arn, maxResults: 100, nextToken: tok }),
          );
          for (const f of page.findings ?? []) findingsRaw.push({ ...f, analyzerType: a.type ?? null });
          tok = page.nextToken;
        } while (tok !== undefined);
      }
      const earliest = active
        .map((a) => (a.createdAt instanceof Date ? a.createdAt.toISOString() : a.createdAt))
        .filter((x): x is string => typeof x === "string" && x.length > 0)
        .sort()[0];
      raw.accessanalyzer = { analyzers: active, findings: findingsRaw };
      snapshots.push({
        service: "accessanalyzer",
        enabled: true,
        enabled_at: earliest ?? null,
        analyzer_types: [...new Set(active.map((a) => a.type ?? "unknown"))].sort(),
        note: `${active.length} active analyzer(s)`,
        read_at: now,
        unread: null,
        findings: parseAccessAnalyzerFindings(findingsRaw),
      });
    }
  } catch (e) {
    snapshots.push(unreadNative("accessanalyzer", analyzerEnabled, e));
  }

  // 5. Inspector
  let inspectorEnabled: boolean | null = null;
  try {
    const insp = deps.inspector ?? new Inspector2Client({ region, requestHandler: handler });
    const st = await insp.send(new BatchGetAccountStatusCommand({}));
    if ((st.failedAccounts?.length ?? 0) > 0) {
      const firstFail = st.failedAccounts?.[0];
      throw new Error(
        `Inspector BatchGetAccountStatus failed: ${firstFail?.errorCode ?? "unknown"} ${firstFail?.errorMessage ?? ""}`.trim(),
      );
    }
    const acct = st.accounts?.[0];
    if (acct === undefined) {
      throw new Error("Inspector BatchGetAccountStatus returned no account status");
    }
    const status = acct.state?.status;
    if (status === undefined) throw new Error("Inspector BatchGetAccountStatus returned no service status");
    inspectorEnabled = status === "ENABLED";
    const findingsRaw: unknown[] = [];
    if (inspectorEnabled) {
      let nextToken: string | undefined;
      do {
        const page = await insp.send(new ListInspectorFindingsCommand({ maxResults: 100, nextToken }));
        for (const f of page.findings ?? []) findingsRaw.push(f);
        nextToken = page.nextToken;
      } while (nextToken !== undefined);
    }
    raw.inspector = {
      status,
      resource_state: acct.resourceState,
      findings: findingsRaw,
    };
    snapshots.push({
      service: "inspector",
      enabled: inspectorEnabled,
      enabled_at: null,
      note: `status ${status}`,
      read_at: now,
      unread: null,
      findings: parseInspectorFindings(findingsRaw),
    });
  } catch (e) {
    snapshots.push(unreadNative("inspector", inspectorEnabled, e));
  }

  return { snapshots, raw };
}
