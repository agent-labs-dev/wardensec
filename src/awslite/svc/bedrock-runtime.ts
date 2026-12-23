import { AwsError, type HttpResponse, httpsTransport, type Transport, TransportError } from "../http.js";
import { JsonError, type JsonInput, type JsonObjectInput, parseJson, serializeJson } from "../json.js";
import { ProtocolInputError, regionalEndpoint } from "../protocol.js";
import { restJsonClient, restPath } from "../restjson.js";
import { type DocumentValue, doc, int, list, opt, req, str, struct } from "../shape.js";
import { checkPattern, checkText, checkWhole, clientOptionsAt, type ServiceOptions } from "./service.js";

// Bedrock Runtime (REST-JSON): Converse, the one call every agent model turn goes through. A model that cannot be
// forced is called in "text" mode: the schema goes first in the system prompt and the answer's text is read by the same
// strict JSON reader.

const SERVICE = "bedrock";

export const TURN_TOOL = "turn";
const PROBE_TOOL = "warden_probe";
export const CONNECT_DEADLINE_MS = 10_000;
export const RESPONSE_DEADLINE_MS = 90_000;
export const CONVERSE_MAX_RESPONSE_BYTES = 1024 * 1024;
export const MAX_CACHE_POINTS = 4;
export const THROTTLE_RETRIES = 2;
// Equal jitter: retry n waits between half and all of BACKOFF_MS * 2^(n-1).
export const BACKOFF_MS = 1000;
// A retry is not started unless this much of the wall is left after its pause.
export const MIN_ATTEMPT_MS = 1000;

const MAX_MESSAGES = 64;
const MAX_BLOCKS = 64;
const MAX_TEXT = 400_000;
export const MAX_TOKENS_CEILING = 32_000;

// A Bedrock AccessDenied, by the policy type AWS's message names: a service or resource control policy; the role's own
// identity-based policy, its permissions boundary or its session policy; or none of those.
export const AGENT_DENIED_CODES = Object.freeze([
  "AGENT_DENIED_ORG_POLICY",
  "AGENT_DENIED_IDENTITY",
  "AGENT_DENIED_UNNAMED",
] as const);
export type AgentDeniedCode = (typeof AGENT_DENIED_CODES)[number];

// AGENT_NO_ACCESS is a session that could not be had (credentials, assume role), never a Bedrock AccessDenied.
export const AGENT_ERROR_CODES = Object.freeze([
  "AGENT_NO_ACCESS",
  ...AGENT_DENIED_CODES,
  "AGENT_MODEL_UNAVAILABLE",
  "AGENT_THROTTLED",
  "AGENT_PROVIDER_ERROR",
] as const);
export type AgentErrorCode = (typeof AGENT_ERROR_CODES)[number];

// A model call that did not produce an answer. The message is the code; AWS's code (already checked for shape by
// awslite) and status are kept for the record, AWS's message never is.
export class AgentCallError extends Error {
  override readonly name = "AgentCallError";
  constructor(
    readonly code: AgentErrorCode,
    readonly awsCode: string | null,
    readonly status: number | null,
    readonly attempts: number,
  ) {
    super(code);
  }
}

const NO_ACCESS: ReadonlySet<string> = new Set(["AccessDeniedException"]);
const UNAVAILABLE: ReadonlySet<string> = new Set([
  "ResourceNotFoundException",
  "ValidationException",
  "ModelNotReadyException",
]);
const THROTTLED: ReadonlySet<string> = new Set(["ThrottlingException", "ServiceQuotaExceededException"]);

// The policy types an AccessDenied message names, in the two forms AWS writes: "with an explicit deny in a <type>" and
// "because no <type> allows the <action> action"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied.html). The other types AWS documents
// (an endpoint, resource-based or trust policy) are unnamed here.
const DENIED_BY: Readonly<Record<string, AgentDeniedCode>> = {
  "service control policy": "AGENT_DENIED_ORG_POLICY",
  "resource control policy": "AGENT_DENIED_ORG_POLICY",
  "identity-based policy": "AGENT_DENIED_IDENTITY",
  "permissions boundary": "AGENT_DENIED_IDENTITY",
  "session policy": "AGENT_DENIED_IDENTITY",
  "VPC endpoint policy": "AGENT_DENIED_UNNAMED",
  "resource-based policy": "AGENT_DENIED_UNNAMED",
  "role trust policy": "AGENT_DENIED_UNNAMED",
};
const POLICY_TYPE_NAMED = new RegExp(
  `\\b(?:with an explicit deny in (?:a|an|the)|because no) (${Object.keys(DENIED_BY).join("|")})\\b`,
  "g",
);
const MAX_MESSAGE = 4096;

// The class of an AccessDenied message. AWS names at most one policy type, so a message that names none, or more than
// one class, is unnamed. Only the class leaves this function: the message text is never kept.
export function deniedCodeOfMessage(message: unknown): AgentDeniedCode {
  if (typeof message !== "string" || message.length > MAX_MESSAGE) return "AGENT_DENIED_UNNAMED";
  const found = new Set([...message.matchAll(POLICY_TYPE_NAMED)].map((m) => DENIED_BY[m[1] as string]));
  const [only] = found;
  return found.size === 1 && only !== undefined ? only : "AGENT_DENIED_UNNAMED";
}

// The class of an answer's AccessDenied message, read from the JSON body's message field.
function deniedCodeOfAnswer(res: HttpResponse): AgentDeniedCode {
  let body: DocumentValue;
  try {
    body = parseJson(res.body.toString("utf8"));
  } catch (e) {
    if (e instanceof JsonError) return "AGENT_DENIED_UNNAMED";
    throw e;
  }
  if (!isDocObject(body)) return "AGENT_DENIED_UNNAMED";
  const key = ["message", "Message"].find((k) => Object.hasOwn(body, k));
  return deniedCodeOfMessage(key === undefined ? undefined : body[key]);
}

// The closed code for an error a Converse exchange threw. `denied` is the class of the AccessDenied answer's message
// when it was read; an AccessDenied read without it is unnamed.
export function agentErrorCode(e: unknown, denied: AgentDeniedCode | null = null): AgentErrorCode {
  if (e instanceof AwsError) {
    if (NO_ACCESS.has(e.code)) return denied ?? "AGENT_DENIED_UNNAMED";
    if (UNAVAILABLE.has(e.code)) return "AGENT_MODEL_UNAVAILABLE";
    if (THROTTLED.has(e.code) || e.kind === "throttled") return "AGENT_THROTTLED";
    return "AGENT_PROVIDER_ERROR";
  }
  return "AGENT_PROVIDER_ERROR";
}

// ---------------------------------------------------------------------------------------------------------------
//
// Input.

// A foundation model id, an inference profile id (us., eu., apac., global.) or the ARN of either.
const MODEL_ID = /^[a-z0-9][a-z0-9-]{0,62}(\.[a-z0-9][a-z0-9-]{0,62}){1,2}(:[a-z0-9-]{1,63}){0,2}$/;
const MODEL_ARN =
  /^arn:aws(-[a-z]+){0,2}:bedrock:[a-z0-9-]{1,20}:(\d{12})?:(foundation-model|inference-profile|application-inference-profile|provisioned-model|imported-model|custom-model-deployment)\/[A-Za-z0-9._:-]{1,2048}$/;
const TOOL_USE_ID = /^[A-Za-z0-9_-]{1,64}$/;
const TOOL_NAME = /^[A-Za-z0-9_-]{1,64}$/;
const STOP_REASON = /^[a-z_]{1,64}$/;

export function checkModelId(v: string): string {
  if (typeof v !== "string" || !(MODEL_ID.test(v) || MODEL_ARN.test(v))) {
    throw new ProtocolInputError("model id is malformed");
  }
  return v;
}

export type SystemBlock = { readonly kind: "text"; readonly text: string } | { readonly kind: "cache" };

export type MessageBlock =
  | { readonly kind: "text"; readonly text: string }
  | { readonly kind: "cache" }
  // An earlier turn of this conversation, as the model gave it (assistant messages only).
  | { readonly kind: "turn"; readonly id: string; readonly input: JsonObjectInput }
  // What the code answered to that turn (user messages only).
  | { readonly kind: "result"; readonly id: string; readonly text: string; readonly error?: boolean };

export interface Message {
  readonly role: "user" | "assistant";
  readonly content: readonly MessageBlock[];
}

export type TurnMode = "tool" | "text";

export interface ConverseInput {
  readonly purpose?: "probe";
  readonly modelId: string;
  readonly mode: TurnMode;
  // The job's turn schema (JSON Schema, an object type).
  readonly schema: JsonObjectInput;
  readonly system: readonly SystemBlock[];
  readonly messages: readonly Message[];
  readonly maxTokens: number;
  readonly temperature?: number | undefined;
  // A cache point after the tool definition (tool mode).
  readonly cacheTool?: boolean | undefined;
}

export type StopReason =
  | "end_turn"
  | "tool_use"
  | "max_tokens"
  | "stop_sequence"
  | "guardrail_intervened"
  | "content_filtered"
  // The model declined the request (Converse stopReason "refusal"): kept apart from "other" because a refusal is not
  // an answer, and a caller that scores what a model did must never read one as "nothing found".
  | "refusal"
  | "model_context_window_exceeded"
  | "other";
const STOP_REASONS: ReadonlySet<string> = new Set([
  "end_turn",
  "tool_use",
  "max_tokens",
  "stop_sequence",
  "guardrail_intervened",
  "content_filtered",
  "refusal",
  "model_context_window_exceeded",
]);

export interface Usage {
  readonly inputTokens: number;
  readonly outputTokens: number;
  readonly totalTokens: number;
  readonly cacheReadInputTokens: number;
  readonly cacheWriteInputTokens: number;
}

// "missing": the model gave no turn (it stopped early, or answered with text in tool mode).
export type TurnStatus = "ok" | "missing" | "unreadable";

export interface ConverseReply {
  // A JSON object (no prototype) when turnStatus is "ok", otherwise null. Not yet checked against the schema: that
  // is the gates' job (A1.4).
  readonly turn: { readonly [key: string]: DocumentValue } | null;
  readonly turnStatus: TurnStatus;
  // The toolUse id, for the result block of a follow-up (tool mode).
  readonly turnId: string | null;
  readonly stopReason: StopReason;
  // What Bedrock sent, unmapped: a value this client does not know is "other" above and itself here. The client always
  // sets it; a test double may leave it out.
  readonly rawStopReason?: string | undefined;
  readonly usage: Usage;
  readonly latencyMs: number | null;
  readonly attempts: number;
  readonly requestId: string | null;
}

export interface BedrockRuntimeOptions extends ServiceOptions {
  readonly singleAttempt?: true;
  // deadlineMs is the call's wall, retries included: at most (and by default) RESPONSE_DEADLINE_MS.
  // Test seams for the retry pause.
  readonly clock?: (() => number) | undefined;
  readonly sleep?: ((ms: number) => Promise<void>) | undefined;
  readonly random?: (() => number) | undefined;
}

export interface BedrockRuntimeClient {
  converse(input: ConverseInput): Promise<ConverseReply>;
}

const TOOL_DESCRIPTION = "Give this turn as one JSON object that matches the input schema.";
const TEXT_MODE_PREFIX =
  "Answer with exactly one JSON object and nothing else: no prose, no code fence. It must match this JSON Schema:\n";

const CACHE_POINT = { cachePoint: { type: "default" } } as const;

function checkSchema(schema: JsonObjectInput): JsonObjectInput {
  const proto: unknown = typeof schema === "object" && schema !== null ? Object.getPrototypeOf(schema) : undefined;
  if ((proto !== Object.prototype && proto !== null) || Array.isArray(schema) || schema.type !== "object") {
    throw new ProtocolInputError("turn schema is not a JSON Schema for an object");
  }
  serializeJson(schema);
  return schema;
}

// Cache points: never first, never two in a row. Returns how many the list holds.
function countCachePoints(blocks: readonly { readonly kind: string }[], what: string): number {
  let n = 0;
  blocks.forEach((b, i) => {
    if (b.kind !== "cache") return;
    if (i === 0 || blocks[i - 1]?.kind === "cache") {
      throw new ProtocolInputError(`a cache point in ${what} does not follow content`);
    }
    n += 1;
  });
  return n;
}

function systemWire(input: ConverseInput): JsonInput[] {
  const blocks = input.system;
  if (!Array.isArray(blocks) || blocks.length < 1 || blocks.length > MAX_BLOCKS) {
    throw new ProtocolInputError("system prompt has no block or too many");
  }
  const out: JsonInput[] = [];
  if (input.mode === "text") out.push({ text: `${TEXT_MODE_PREFIX}${serializeJson(input.schema)}` });
  for (const b of blocks) {
    if (b.kind === "text") out.push({ text: checkText(b.text, "system text", { max: MAX_TEXT }) });
    else if (b.kind === "cache") out.push(CACHE_POINT);
    else throw new ProtocolInputError("system block is of no known kind");
  }
  return out;
}

function messagesWire(input: ConverseInput): JsonInput[] {
  const messages = input.messages;
  if (!Array.isArray(messages) || messages.length < 1 || messages.length > MAX_MESSAGES) {
    throw new ProtocolInputError("conversation has no message or too many");
  }
  const out: JsonInput[] = [];
  let openTurns: ReadonlySet<string> = new Set();
  messages.forEach((m, i) => {
    const role = i % 2 === 0 ? "user" : "assistant";
    if (m.role !== role) throw new ProtocolInputError("messages do not alternate from the user");
    if (!Array.isArray(m.content) || m.content.length < 1 || m.content.length > MAX_BLOCKS) {
      throw new ProtocolInputError("a message has no block or too many");
    }
    countCachePoints(m.content, "a message");
    const turns = new Set<string>();
    const answered = new Set<string>();
    const content: JsonInput[] = m.content.map((b: MessageBlock): JsonInput => {
      switch (b.kind) {
        case "text":
          return { text: checkText(b.text, "message text", { max: MAX_TEXT }) };
        case "cache":
          return CACHE_POINT;
        case "turn": {
          if (role !== "assistant") throw new ProtocolInputError("a turn block is the assistant's");
          const id = checkPattern(b.id, TOOL_USE_ID, "turn id");
          if (turns.has(id)) throw new ProtocolInputError("a turn id is used twice");
          turns.add(id);
          const proto: unknown = typeof b.input === "object" && b.input !== null ? Object.getPrototypeOf(b.input) : 0;
          if ((proto !== Object.prototype && proto !== null) || Array.isArray(b.input)) {
            throw new ProtocolInputError("a turn's input is not a JSON object");
          }
          return input.mode === "tool"
            ? { toolUse: { toolUseId: id, name: TURN_TOOL, input: b.input } }
            : { text: serializeJson(b.input) };
        }
        case "result": {
          if (role !== "user") throw new ProtocolInputError("a result block is the user's");
          const id = checkPattern(b.id, TOOL_USE_ID, "result id");
          if (!openTurns.has(id) || answered.has(id)) {
            throw new ProtocolInputError("a result answers no turn of the message before it");
          }
          answered.add(id);
          const text = checkText(b.text, "result text", { max: MAX_TEXT });
          if (input.mode === "text") return { text };
          return {
            toolResult: { toolUseId: id, content: [{ text }], ...(b.error === true ? { status: "error" } : {}) },
          };
        }
        default:
          throw new ProtocolInputError("message block is of no known kind");
      }
    });
    if (role === "user" && answered.size !== openTurns.size) {
      throw new ProtocolInputError("a turn of the message before is left without a result");
    }
    openTurns = role === "assistant" ? turns : new Set();
    out.push({ role, content });
  });
  if (messages.length % 2 === 0) throw new ProtocolInputError("the conversation does not end with the user");
  return out;
}

export function converseBody(input: ConverseInput): JsonObjectInput {
  if (input.mode !== "tool" && input.mode !== "text") throw new ProtocolInputError("turn mode is of no known kind");
  checkSchema(input.schema);
  checkWhole(input.maxTokens, 1, MAX_TOKENS_CEILING, "max tokens");
  const t = input.temperature;
  if (t !== undefined && (typeof t !== "number" || !Number.isFinite(t) || t < 0 || t > 1)) {
    throw new ProtocolInputError("temperature is out of range");
  }
  if (input.purpose === "probe" && (input.mode !== "tool" || input.maxTokens > 64 || input.cacheTool === true)) {
    throw new ProtocolInputError("invalid probe request");
  }
  const system = systemWire(input);
  const messages = messagesWire(input);
  const cacheTool = input.cacheTool === true;
  if (cacheTool && input.mode !== "tool") throw new ProtocolInputError("only tool mode has a tool to cache");
  const caches =
    countCachePoints(input.system, "the system prompt") +
    input.messages.reduce((n, m) => n + m.content.filter((b) => b.kind === "cache").length, 0) +
    (cacheTool ? 1 : 0);
  if (caches > MAX_CACHE_POINTS) throw new ProtocolInputError("more cache points than Bedrock takes");
  const body: Record<string, JsonInput> = {
    inferenceConfig: { maxTokens: input.maxTokens, ...(t === undefined ? {} : { temperature: t }) },
    messages,
    system,
  };
  if (input.mode === "tool") {
    const name = input.purpose === "probe" ? PROBE_TOOL : TURN_TOOL;
    const tools: JsonInput[] = [
      { toolSpec: { name, description: TOOL_DESCRIPTION, inputSchema: { json: input.schema } } },
    ];
    if (cacheTool) tools.push(CACHE_POINT);
    body.toolConfig = { tools, toolChoice: { tool: { name } } };
  }
  return body;
}

// ---------------------------------------------------------------------------------------------------------------
//
// The answer.

const Count = int();
const ConverseOutput = struct({
  output: req(
    struct({
      message: req(
        struct({
          role: req(str({ pattern: /^assistant$/ })),
          content: req(
            list(
              struct({
                text: opt(str({ maxLength: CONVERSE_MAX_RESPONSE_BYTES })),
                toolUse: opt(
                  struct({
                    toolUseId: req(str({ pattern: TOOL_USE_ID })),
                    name: req(str({ pattern: TOOL_NAME })),
                    input: req(doc()),
                  }),
                ),
              }),
              { maxItems: MAX_BLOCKS },
            ),
          ),
        }),
      ),
    }),
  ),
  stopReason: req(str({ pattern: STOP_REASON })),
  usage: req(
    struct({
      inputTokens: req(Count),
      outputTokens: req(Count),
      totalTokens: req(Count),
      cacheReadInputTokens: opt(Count),
      cacheWriteInputTokens: opt(Count),
    }),
  ),
  metrics: opt(struct({ latencyMs: opt(Count) })),
});

type DocObject = { readonly [key: string]: DocumentValue };

function isDocObject(v: DocumentValue): v is DocObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

type Content = ReadonlyArray<{
  readonly text: string | null;
  readonly toolUse: { readonly toolUseId: string; readonly name: string; readonly input: DocumentValue } | null;
}>;

function readTurn(
  mode: TurnMode,
  content: Content,
  expectedTool: string,
): { turn: DocObject | null; turnStatus: TurnStatus; turnId: string | null } {
  const uses = content.flatMap((b) => (b.toolUse === null ? [] : [b.toolUse]));
  if (mode === "tool") {
    if (uses.length === 0) return { turn: null, turnStatus: "missing", turnId: null };
    const use = uses[0];
    if (uses.length > 1 || use === undefined || use.name !== expectedTool || !isDocObject(use.input)) {
      return { turn: null, turnStatus: "unreadable", turnId: null };
    }
    return { turn: use.input, turnStatus: "ok", turnId: use.toolUseId };
  }
  // Text mode offers no tool, so a tool use is not an answer to it.
  if (uses.length > 0) return { turn: null, turnStatus: "unreadable", turnId: null };
  const text = content.map((b) => b.text ?? "").join("");
  if (text.trim() === "") return { turn: null, turnStatus: "missing", turnId: null };
  let value: DocumentValue;
  try {
    value = parseJson(text.trim());
  } catch (e) {
    if (e instanceof JsonError) return { turn: null, turnStatus: "unreadable", turnId: null };
    throw e;
  }
  return isDocObject(value)
    ? { turn: value, turnStatus: "ok", turnId: null }
    : { turn: null, turnStatus: "unreadable", turnId: null };
}

// ---------------------------------------------------------------------------------------------------------------
//
// The client.

const defaultSleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

let sharedTransport: Transport | null = null;
function defaultTransport(): Transport {
  sharedTransport ??= httpsTransport();
  return sharedTransport;
}

export function bedrockRuntimeClient(opts: BedrockRuntimeOptions): BedrockRuntimeClient {
  const regional = regionalEndpoint("bedrock-runtime", opts.region, {
    signingName: SERVICE,
    dnsSuffix: opts.dnsSuffix,
  });
  const endpoint =
    opts.host === undefined
      ? regional
      : { host: opts.host, signingRegion: regional.signingRegion, signingName: regional.signingName };
  const wall = checkWhole(opts.deadlineMs ?? RESPONSE_DEADLINE_MS, 1, RESPONSE_DEADLINE_MS, "call deadline");
  const clock = opts.clock ?? (() => performance.now());
  const sleep = opts.sleep ?? defaultSleep;
  const random = opts.random ?? Math.random;
  const transport = opts.transport ?? defaultTransport();

  return {
    async converse(input) {
      const modelId = checkModelId(input.modelId);
      const body = converseBody(input);
      const path = restPath("/model/{modelId}/converse", { modelId });
      const start = clock();
      const limit = input.purpose === "probe" ? Math.min(wall, 15_000) : wall;
      const retries = input.purpose === "probe" || opts.singleAttempt === true ? 0 : THROTTLE_RETRIES;
      for (let attempt = 1; ; attempt += 1) {
        const remaining = Math.min(limit, Math.ceil(limit - (clock() - start)));
        if (remaining < 1) throw new AgentCallError("AGENT_PROVIDER_ERROR", null, null, attempt - 1);
        // Each attempt reads its own answer's denial class, so concurrent calls never see each other's.
        let denied: AgentDeniedCode | null = null;
        const client = restJsonClient({
          ...clientOptionsAt(endpoint, opts),
          transport: async (req) => {
            const res = await transport(req);
            if (res.status === 403) denied = deniedCodeOfAnswer(res);
            return res;
          },
          deadlineMs: remaining,
          connectDeadlineMs: Math.min(CONNECT_DEADLINE_MS, remaining),
        });
        try {
          const r = await client.call("Converse", { method: "POST", path, body }, ConverseOutput, {
            maxResponseBytes: CONVERSE_MAX_RESPONSE_BYTES,
          });
          const v = r.value;
          const u = v.usage;
          const counts = [u.inputTokens, u.outputTokens, u.totalTokens, u.cacheReadInputTokens ?? 0];
          counts.push(u.cacheWriteInputTokens ?? 0, v.metrics?.latencyMs ?? 0);
          if (counts.some((n) => n < 0)) throw new AgentCallError("AGENT_PROVIDER_ERROR", null, r.status, attempt);
          return {
            ...readTurn(input.mode, v.output.message.content, input.purpose === "probe" ? PROBE_TOOL : TURN_TOOL),
            stopReason: (STOP_REASONS.has(v.stopReason) ? v.stopReason : "other") as StopReason,
            rawStopReason: v.stopReason,
            usage: {
              inputTokens: u.inputTokens,
              outputTokens: u.outputTokens,
              totalTokens: u.totalTokens,
              cacheReadInputTokens: u.cacheReadInputTokens ?? 0,
              cacheWriteInputTokens: u.cacheWriteInputTokens ?? 0,
            },
            latencyMs: v.metrics?.latencyMs ?? null,
            attempts: attempt,
            requestId: r.requestId,
          };
        } catch (e) {
          if (e instanceof ProtocolInputError || e instanceof AgentCallError) throw e;
          if (!(e instanceof AwsError || e instanceof TransportError)) throw e;
          const code = agentErrorCode(e, denied);
          const awsCode = e instanceof AwsError ? e.code : null;
          const status = e instanceof AwsError ? e.status : null;
          if (code !== "AGENT_THROTTLED" || attempt > retries) {
            throw new AgentCallError(code, awsCode, status, attempt);
          }
          const step = BACKOFF_MS * 2 ** (attempt - 1);
          const pause = Math.floor(step / 2 + random() * (step / 2));
          if (clock() - start + pause + MIN_ATTEMPT_MS > limit)
            throw new AgentCallError(code, awsCode, status, attempt);
          await sleep(pause);
        }
      }
    },
  };
}
