import { LookupEventsCommand } from "@aws-sdk/client-cloudtrail";
import { GetRolePolicyCommand } from "@aws-sdk/client-iam";
import { AssumeRoleCommand, type AssumeRoleCommandOutput } from "@aws-sdk/client-sts";
import { z } from "zod";
import {
  AGENT_INVOKE_POLICY,
  AGENT_INVOKE_ROLE,
  type AssumedInvoke,
  assumeInvokeOnly,
  InvokeCredentialsError,
  invokeOnlyClient,
} from "../../agent/credentials.js";
import type { FollowupRequest } from "../../agent/followup.js";
import type { RuntimePorts } from "../../agent/runtime.js";
import type { HubSession } from "../../aws/identity.js";
import type { BedrockRuntimeClient, BedrockRuntimeOptions } from "../../awslite/svc/bedrock-runtime.js";
import { cloudFormationClient } from "../../awslite/svc/cloudformation.js";
import { STACK_NAMES } from "../../install/contract.js";
import { notRead, type Read, read } from "../../model/estate-read.js";
import { stateKeys } from "../../model/manifest.js";
import { RunId } from "../../model/primitives.js";
import { type EventContext, normaliseLookupEvent } from "../../normalise/events.js";
import { errorInfo } from "../../obs/errors.js";
import type { StateStore } from "../../state/index.js";
import { awsliteCredentialsFor } from "../awslite-creds.js";
import type { StepContext } from "../lifecycle.js";
import { scanReadPass } from "../scan-read.js";
import type { FollowupPorts } from "./followup.js";

// The agents step's production ports: the model client on the invoke-only session, the follow-up reads the run can
// answer, and the single-flight lease in the state bucket.

// ---- the model ----

/** The hub's two model lists, as the invoke role's grant holds them. */
export interface AgentGrant {
  /** AgentModelArns: the profiles and the on-demand models, which the role may call directly. */
  readonly models: readonly string[];
  /** AgentRoutedModelArns: the foundation models a chosen profile routes to, which it may call only through one. */
  readonly routed: readonly string[];
}

const INVOKE = "bedrock:invokemodel";
const PROFILE_KEY = "bedrock:inferenceprofilearn";
// IAM's exact-match operators: a pattern operator would let the condition match more than the chosen profiles.
const EXACT_OPERATORS: ReadonlySet<string> = new Set(["StringEquals", "ArnEquals"]);
const MODEL_ARN =
  /^arn:aws(-[a-z]+)*:bedrock:([a-z]{2}(-[a-z]+)+-[0-9])?:([0-9]{12})?:(foundation-model|inference-profile)\/[A-Za-z0-9._:-]{1,128}$/;
const FOUNDATION_MODEL = /^arn:aws(-[a-z]+)*:bedrock:[^:]*::foundation-model\//;

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const listOf = (v: unknown): string[] | null =>
  typeof v === "string" ? [v] : Array.isArray(v) && v.every((x) => typeof x === "string") ? [...v] : null;

// Whether a statement's condition is exactly one exact-match test of the inference profile the call goes through.
function boundToProfile(condition: unknown): boolean {
  if (!isRecord(condition)) return false;
  const ops = Object.entries(condition);
  if (ops.length !== 1) return false;
  const [op, tests] = ops[0] as [string, unknown];
  if (!EXACT_OPERATORS.has(op) || !isRecord(tests)) return false;
  const keys = Object.entries(tests);
  if (keys.length !== 1) return false;
  const [key, values] = keys[0] as [string, unknown];
  const list = listOf(values);
  return key.toLowerCase() === PROFILE_KEY && list !== null && list.length > 0;
}

/**
 * The hub's two lists from the invoke role's policy document: each Allow of bedrock:InvokeModel with no condition holds
 * AgentModelArns, and each one bound to the inference profile the call goes through holds AgentRoutedModelArns (none
 * when every role calls its model on demand). A document of any other shape, a resource that is not a Bedrock model ARN,
 * a routed resource that is not a foundation model, or no directly callable model reads as nothing.
 */
export function agentGrantOf(document: string): Read<AgentGrant> {
  let doc: unknown;
  try {
    doc = JSON.parse(document);
  } catch {
    return notRead("agent grant: not a policy document");
  }
  const statements = isRecord(doc) ? (Array.isArray(doc.Statement) ? doc.Statement : [doc.Statement]) : [];
  const models: string[] = [];
  const routed: string[] = [];
  for (const st of statements) {
    if (!isRecord(st)) return notRead("agent grant: a statement of another shape");
    const extra = Object.keys(st).filter((k) => !["Sid", "Effect", "Action", "Resource", "Condition"].includes(k));
    const actions = listOf(st.Action);
    const resources = listOf(st.Resource);
    if (
      extra.length > 0 ||
      st.Effect !== "Allow" ||
      actions === null ||
      actions.length !== 1 ||
      (actions[0] as string).toLowerCase() !== INVOKE ||
      resources === null ||
      resources.length === 0 ||
      !resources.every((r) => MODEL_ARN.test(r))
    ) {
      return notRead("agent grant: a statement of another shape");
    }
    if (st.Condition === undefined) models.push(...resources);
    else if (boundToProfile(st.Condition) && resources.every((r) => FOUNDATION_MODEL.test(r)))
      routed.push(...resources);
    else return notRead("agent grant: a condition of another shape");
  }
  if (models.length === 0) return notRead("agent grant: no model");
  return read({ models: [...new Set(models)].sort(), routed: [...new Set(routed)].sort() });
}

const noSuchEntity = (e: unknown): boolean =>
  e instanceof Error && (e.name === "NoSuchEntityException" || e.name === "NoSuchEntity");

/**
 * The hub's AgentModelArns and AgentRoutedModelArns, read where the hub stack writes them: the invoke role's own
 * policy (iam:GetRolePolicy, which the run's hub read role holds; its document comes back URL-encoded). The hub stack
 * makes that role only when AgentModelArns is set (condition AgentsOn), so IAM answering NoSuchEntity is the hub
 * granting no model: read as empty lists, whether the stack left the role out or it was deleted out of band;
 * the words say only that no invoke role is there. Not read, and logged, for any other answer.
 */
export async function readAgentGrant(ctx: StepContext, hub: HubSession): Promise<Read<AgentGrant>> {
  let document: string | undefined;
  try {
    const iam = ctx.clients.client("iam", { account: hub.account, region: ctx.run.home_region });
    const out = await scanReadPass("agents_reads", () =>
      iam.send(new GetRolePolicyCommand({ RoleName: AGENT_INVOKE_ROLE, PolicyName: AGENT_INVOKE_POLICY }), {
        abortSignal: ctx.signal,
      }),
    );
    document = out.PolicyDocument;
  } catch (e) {
    if (noSuchEntity(e)) return read({ models: [], routed: [] });
    // which IAM answer left the grant unread, so a live run tells this apart from a hub with no invoke role
    ctx.log.warn("agents.grant.unread", { error: errorInfo(e) });
    return notRead("agent grant: the invoke role policy");
  }
  if (document === undefined) return notRead("agent grant: the invoke role policy");
  let text: string;
  try {
    text = decodeURIComponent(document);
  } catch {
    return notRead("agent grant: not a policy document");
  }
  return agentGrantOf(text);
}

// ---- the model's network path ----

/** The hub stack's parameters and outputs, as DescribeStacks answers them. */
export interface HubStackFacts {
  readonly created?: Date;
  readonly status?: string;
  readonly parameters: Readonly<Record<string, string>>;
  readonly outputs: Readonly<Record<string, string>>;
}

/**
 * The protected hub stack gets this parameter from the base stack's DeployRoleArn. Alpha.4 and legacy stacks can
 * omit it. An unread stack or an unrecognized value supplies no deployment exemption.
 */
export function deployGenerationOf(stack: Pick<HubStackFacts, "parameters"> | null): "1" | "2" | null {
  if (!stack) return null;
  const suffix = stack.parameters.DeployRoleSuffix;
  if (suffix === undefined || suffix === "") return "1";
  return suffix === "V2" ? "2" : null;
}

const REGION = /^[a-z]{2}(?:-[a-z]+)+-\d{1,2}$/;
// An interface endpoint's own Regional DNS name: <endpoint id>[-<suffix>].<service>.<region>.vpce.<domain>
// (https://docs.aws.amazon.com/vpc/latest/privatelink/privatelink-access-aws-services.html).
const ENDPOINT_LEAD = /^vpce-[0-9a-f]{8,17}(?:-[0-9a-z]{1,16})?$/;
const listEmpty = (v: string): boolean => v.split(",").join("") === "";

/**
 * The host the agents' Bedrock Runtime calls go to: the hub's own endpoint's DNS name (output AgentEndpointDns) when the
 * hub created that endpoint, as its condition does (AgentsOn and CreateEndpoints: AgentModelArns set, ReuseEndpointIds
 * empty); null when it created none, and the regional name is called. Its private DNS is off, so the regional name never
 * reaches it, and AWS applies an endpoint policy only to requests sent through that endpoint
 * (https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html). Not read when there is no hub stack,
 * a parameter is missing, or the endpoint exists and its output is not that endpoint's name in the hub's Region.
 */
export function agentEndpointOf(stack: HubStackFacts | null, region: string, partition: string): Read<string | null> {
  if (stack === null) return notRead("agent endpoint: no hub stack");
  const models = stack.parameters.AgentModelArns;
  const reused = stack.parameters.ReuseEndpointIds;
  if (models === undefined || reused === undefined) return notRead("agent endpoint: the hub stack parameters");
  if (listEmpty(models) || !listEmpty(reused)) return read(null);
  const dns = stack.outputs.AgentEndpointDns ?? "";
  const domain = partition === "aws-cn" ? "amazonaws.com.cn" : "amazonaws.com";
  const tail = `.bedrock-runtime.${region}.vpce.${domain}`;
  const lead = dns.endsWith(tail) ? dns.slice(0, -tail.length) : "";
  return REGION.test(region) && ENDPOINT_LEAD.test(lead) ? read(dns) : notRead("agent endpoint: its DNS name");
}

// The hub stack, read with the scanner's own session (its boundary admits DescribeStacks on the hub stack alone); null
// when the answer holds no such stack.
export function hubStackOf(ctx: StepContext, hub: HubSession): Promise<HubStackFacts | null> {
  return hubStackIn({
    broker: ctx.broker,
    clients: ctx.clients,
    hub_account: hub.account,
    home_region: ctx.run.home_region,
  });
}

export async function hubStackIn(input: Parameters<typeof awsliteCredentialsFor>[0]): Promise<HubStackFacts | null> {
  const credentials = await awsliteCredentialsFor(input)(input.hub_account);
  if (credentials === null) throw new Error("no session for the hub account");
  const cfn = cloudFormationClient({ region: input.home_region, credentials: () => credentials });
  const page = await scanReadPass("agents_reads", () => cfn.describeStacks(STACK_NAMES.hub, null));
  const s = page.items.find((x) => x.stackName === STACK_NAMES.hub);
  if (s === undefined) return null;
  const map = (xs: readonly { key: string; value: string | null }[]) =>
    Object.fromEntries(xs.map((x) => [x.key, x.value ?? ""]));
  return { created: s.creationTime, status: s.stackStatus, parameters: map(s.parameters), outputs: map(s.outputs) };
}

export interface AgentModelDeps {
  /** The hub stack's facts; absent, DescribeStacks with the scanner's session. */
  readonly hubStack?: () => Promise<HubStackFacts | null>;
  /** The Bedrock Runtime client; absent, the awslite one. */
  readonly make?: (opts: BedrockRuntimeOptions) => BedrockRuntimeClient;
  /** The grant the step already read; absent, read here. */
  readonly grant?: Read<AgentGrant>;
}

export interface AgentModelPath {
  readonly grant: Read<AgentGrant>;
  readonly endpoint: Read<string | null>;
  /** Null when the grant or the endpoint was not read, or no session could be had. */
  readonly converse: RuntimePorts["converse"] | null;
}

/**
 * The agents' model path in production: the hub's grant, the host its endpoint answers on, and the invoke session on
 * that host, so every agent call and the route proof pass the endpoint policy. An endpoint whose name cannot be read
 * opens no session: a call on the regional name would skip that policy.
 */
export async function openAgentModel(
  ctx: StepContext,
  hub: HubSession,
  deps: AgentModelDeps = {},
): Promise<AgentModelPath> {
  const grant = deps.grant ?? (await readAgentGrant(ctx, hub));
  let endpoint: Read<string | null>;
  try {
    const stack = await (deps.hubStack ?? (() => hubStackOf(ctx, hub)))();
    endpoint = agentEndpointOf(stack, ctx.run.home_region, hub.partition);
  } catch {
    endpoint = notRead("agent endpoint: the hub stack");
  }
  if (!endpoint.ok) return { grant, endpoint, converse: null };
  const converse = await invokeConverse(ctx, hub, grant, endpoint.value ?? undefined, deps.make);
  return { grant, endpoint, converse };
}

/** Decode an STS response before the short-lived key pair is sealed in the invoke-only credentials. */
export function readAssumedInvoke(
  out: AssumeRoleCommandOutput,
  legacy?: { readonly roleArn: string; readonly expiration: Date },
): AssumedInvoke {
  const c = out.Credentials;
  const expiration = c?.Expiration ?? legacy?.expiration;
  const assumedRoleArn = out.AssumedRoleUser?.Arn ?? legacy?.roleArn;
  if (
    c?.AccessKeyId === undefined ||
    c.SecretAccessKey === undefined ||
    c.SessionToken === undefined ||
    expiration === undefined ||
    assumedRoleArn === undefined
  )
    throw new InvokeCredentialsError("INVOKE_ASSUME_FAILED");
  return {
    credentials: {
      accessKeyId: c.AccessKeyId,
      secretAccessKey: c.SecretAccessKey,
      sessionToken: c.SessionToken,
      expiration,
    },
    assumedRoleArn,
    ...(out.PackedPolicySize === undefined ? {} : { packedPolicySize: out.PackedPolicySize }),
  };
}

/**
 * Converse on Wardensec-Agent-Invoke (A1.2): STS on the hub session assumes the invoke role with a session policy
 * naming exactly the models the hub's grant holds, both lists, and only the Bedrock Runtime client ever holds the keys.
 * Null when the grant was not read or grants no model.
 */
export async function invokeConverse(
  ctx: StepContext,
  hub: HubSession,
  grant: Read<AgentGrant>,
  host?: string,
  make?: (opts: BedrockRuntimeOptions) => BedrockRuntimeClient,
): Promise<RuntimePorts["converse"] | null> {
  if (!grant.ok || grant.value.models.length === 0) return null;
  const models = [...new Set([...grant.value.models, ...grant.value.routed])].sort();
  const sts = ctx.clients.client("sts", { account: hub.account, region: ctx.run.home_region });
  const creds = await assumeInvokeOnly(
    async (i) => {
      const out = await scanReadPass("agents_reads", () =>
        sts.send(
          new AssumeRoleCommand({
            RoleArn: i.roleArn,
            RoleSessionName: i.roleSessionName,
            DurationSeconds: i.durationSeconds,
            Policy: i.policy,
          }),
        ),
      );
      return readAssumedInvoke(out, { roleArn: i.roleArn, expiration: new Date(ctx.run.clock.now() + 900_000) });
    },
    {
      partition: hub.partition,
      hubAccountId: hub.account,
      models,
      sessionName: `wardensec-agent-${ctx.run.run_id.toLowerCase().slice(0, 26)}`,
      nowMs: ctx.run.clock.now(),
    },
  );
  const client = invokeOnlyClient(
    creds,
    {
      region: ctx.run.home_region,
      now: () => new Date(ctx.run.clock.now()),
      ...(host === undefined ? {} : { host }),
    },
    make,
  );
  return (input) => client.converse(input);
}

// ---- follow-up reads ----

// LookupEvents calls the agents may spend in one run after collection (the collect step's reserved slices are spent by
// then; the account-region quota is 2 a second).
export const FOLLOWUP_LOOKUP_CALLS = 20;
const LOOKUP_PAGE = 50;

/** A read the run cannot answer yet: the executor counts it as failed, and nothing is shown. */
export class FollowupNotWired extends Error {
  constructor(readonly api: string) {
    super("FOLLOWUP_NOT_WIRED");
  }
}

/**
 * The follow-up ports the run answers: the stored events, the sweep cache (the run's collected IAM inventory),
 * LookupEvents (targeted by key or user, or by event name) in the account the subject lives in, through that account's
 * session from the run's broker (the hub read role, or the member role's chain: it holds cloudtrail:LookupEvents), and
 * the IAM entity read through the same sessions (iam-read.ts).
 */
export function runFollowupPorts(input: {
  readonly ctx: StepContext;
  readonly hub: HubSession;
  readonly events: () => EventContext;
  readonly keyed: (v: string) => string;
  /**
   * the run's collected inventory records of one IAM principal, by its ARN (the same verified ARNs the cases step names
   * targets by, src/run/case-targets.ts).
   */
  readonly inventory?: (subject: string) => readonly unknown[];
  /**
   * the account a targeted lookup's subject lives in (an access key by the store's events that used it, a user by the
   * inventory's users of that name); null: the hub's.
   */
  readonly accountOf?: (attr: { key: "AccessKeyId" | "Username"; value: string }) => string | null;
  /** the targeted IAM entity read (iam-read.ts iamEntityReader); absent: refused. */
  readonly iamEntity?: FollowupPorts["iamEntity"];
  /** the run's stored events (what persist_post wrote into the snapshot); absent: none. */
  readonly stored?: () => readonly unknown[];
}): FollowupPorts {
  let left = FOLLOWUP_LOOKUP_CALLS;
  const lookup = async (
    account: string,
    region: string,
    attr: { key: "AccessKeyId" | "Username" | "EventName"; value: string },
    window: { start: string; end: string },
  ): Promise<{ events: unknown[]; truncated: boolean }> => {
    if (left <= 0) throw new FollowupNotWired("lookup_events");
    left -= 1;
    // The hub's own client as collection made it; any other account through the broker's chain into it.
    const scope =
      account === input.hub.account
        ? { account: input.hub.account, region: region as never }
        : input.ctx.broker.scope(account as never, region as never);
    if (scope === null) throw new FollowupNotWired("lookup_events");
    const client = input.ctx.clients.client("cloudtrail", scope);
    const out = await scanReadPass("agents_reads", () =>
      client.send(
        new LookupEventsCommand({
          LookupAttributes: [{ AttributeKey: attr.key, AttributeValue: attr.value }],
          StartTime: new Date(window.start),
          EndTime: new Date(window.end),
          MaxResults: LOOKUP_PAGE,
        }),
        { abortSignal: input.ctx.signal },
      ),
    );
    const ectx = input.events();
    const events = (out.Events ?? []).flatMap((raw) => {
      const r = normaliseLookupEvent(raw, ectx);
      return r.ok ? [r.record] : [];
    });
    return { events, truncated: Boolean(out.NextToken) };
  };
  const home = input.ctx.run.home_region;
  return {
    async lookupEvents(req: Extract<FollowupRequest, { api: "lookup_events" | "lookup_names" }>) {
      if (req.api === "lookup_events") {
        const attr = { key: req.attribute, value: req.value };
        const account = input.accountOf?.(attr) ?? input.hub.account;
        return lookup(account, home, attr, req.window);
      }
      const events: unknown[] = [];
      let truncated = false;
      for (const name of req.names) {
        const page = await lookup(input.hub.account, req.region ?? home, { key: "EventName", value: name }, req.window);
        events.push(...page.events);
        truncated ||= page.truncated;
      }
      return { events, truncated };
    },
    insights() {
      return Promise.reject(new FollowupNotWired("insights"));
    },
    iamEntity(req) {
      return input.iamEntity === undefined ? Promise.reject(new FollowupNotWired("iam_entity")) : input.iamEntity(req);
    },
    simulate() {
      return Promise.reject(new FollowupNotWired("simulate"));
    },
    sweepCache: (filter) => {
      const subject = filter.subject ?? filter.principal;
      return { evidence: subject === undefined || input.inventory === undefined ? [] : input.inventory(subject) };
    },
    storedEvents: () => input.stored?.() ?? [],
    lookupSlack: () => Math.max(0, left),
    keyed: input.keyed,
  };
}

// ---- single flight ----

export const AGENTS_LEASE_MS = 600_000;

export const FlightMarker = z.strictObject({ run_id: RunId, started_ms: z.number().int().min(0) });

export type FlightAnswer = { readonly ok: true } | { readonly ok: false; readonly held_by: string };

/** The durable single flight (A1.11, W02): one write-once marker per 10-minute slot under agent/flight/. */
export async function takeFlight(store: StateStore, runId: string, nowMs: number): Promise<FlightAnswer> {
  const slot = Math.floor(nowMs / AGENTS_LEASE_MS);
  try {
    const prev = await scanReadPass("agents_reads", () =>
      store.getJson(FlightMarker, stateKeys.agentFlight(store.scope, slot - 1)),
    );
    if (prev !== null && prev.run_id !== runId && nowMs - prev.started_ms < AGENTS_LEASE_MS) {
      const done = await scanReadPass("agents_reads", () =>
        store.getBytes(stateKeys.agentRun(store.scope, prev.run_id)),
      );
      if (done === null) return { ok: false, held_by: prev.run_id };
    }
    const mine = FlightMarker.parse({ run_id: runId, started_ms: nowMs });
    try {
      await store.putJsonOnce(FlightMarker, stateKeys.agentFlight(store.scope, slot), mine);
    } catch {
      const held = await scanReadPass("agents_reads", () =>
        store.getJson(FlightMarker, stateKeys.agentFlight(store.scope, slot)),
      ).catch(() => null);
      return { ok: false, held_by: held?.run_id ?? "unknown" };
    }
    return { ok: true };
  } catch {
    return { ok: false, held_by: "unread" };
  }
}
