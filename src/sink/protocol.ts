import { z } from "zod";
import { FindingProjection } from "../llm/project.js";
import { EvidenceProjection } from "../model/group.js";
import { FindingId, RunId, Token } from "../model/primitives.js";

// The wire contract between the scanner and the sink.

export const SINK_AUDIENCE = "wardensec-sink";
// /v1/chat carries one finding's projection, up to twelve evidence projections, twelve turns of up to 4,000 characters
// and the question: tens of KB at most, so it gets a cap of its own rather than the completion's.
export const MAX_CHAT_BODY_BYTES = 256 * 1024;
export const DEFAULT_PORT = 8080;

export const Tier = z.enum(["t2", "t3"]);
export const Attempt = z.enum(["primary", "repair", "fallback"]);

// The console's per-finding chat. The console sends handles, never names: the sink sweeps the
// person's words, holds the projection and the evidence to the model allowlist, and gates the answer on the way back.
export const ChatTurn = z.strictObject({ role: z.enum(["user", "assistant"]), text: z.string().min(1).max(4000) });
export type ChatTurn = z.infer<typeof ChatTurn>;

export const ChatRequest = z.strictObject({
  run_id: RunId,
  fid: FindingId,
  // A keyed hash of the person asking (console/intent.ts actorHash): the per-person cap without a name.
  actor: z.string().regex(/^[0-9a-f]{64}$/),
  projection: FindingProjection,
  evidence: z.array(EvidenceProjection).max(12),
  turns: z.array(ChatTurn).max(12),
  question: z.string().min(1).max(2000),
});
export type ChatRequest = z.infer<typeof ChatRequest>;

// A decision the model proposes. Never a write: the console renders it as a draft a person reviews and signs.
export const ChatAction = z.strictObject({
  propose: z.enum(["false_positive", "accepted_risk", "documented_exception"]),
  note: z.string().min(1).max(200),
  confidence: z.enum(["low", "medium", "high"]),
});
export type ChatAction = z.infer<typeof ChatAction>;

export const ChatResponse = z.strictObject({
  answer: z.string().max(4000),
  actions: z.array(ChatAction).max(2),
  usd: z.number().min(0),
});
export type ChatResponse = z.infer<typeof ChatResponse>;

export const TierRoutability = z.strictObject({
  slug: z.string(),
  ok: z.boolean(),
  codes: z.array(Token),
  supported_parameters: z.array(z.string()),
  // The router's own sentence when the probe failed (never the key, never a payload).
  detail: z.string().max(200).optional(),
});
export type TierRoutability = z.infer<typeof TierRoutability>;

// The transport the scanner's sink client dials the in-process sink with (local.ts): the request shape of fetch, the
// answer's status and text.
export type FetchLike = (
  url: string,
  init: {
    method: string;
    headers: Record<string, string>;
    body?: string;
    signal?: AbortSignal;
    redirect?: "error";
  },
) => Promise<{ status: number; text(): Promise<string> }>;

export const PreflightResponse = z.strictObject({
  ok: z.boolean(),
  // The workspace/bot a sink pins.
  slack_pinned: z.strictObject({ team_id: z.string(), bot_id: z.string() }),
  // How the pin is held, so preflight cannot report a pin nothing enforces: "bot" is the auth.test identity checked
  // before the first post, "unverified" a token that has not answered yet.
  pin_source: z.enum(["bot", "unverified"]).default("unverified"),
  llm_enabled: z.boolean(),
  tiers: z.record(z.string(), TierRoutability),
  codes: z.array(Token),
});
export type PreflightResponse = z.infer<typeof PreflightResponse>;

// GET /v1/secrets: 8 hex of sha256 per secret the sink runs, nothing else (a Slack webhook is the push step's).
export const SinkSecretsResponse = z.strictObject({
  model_key: z
    .string()
    .regex(/^[0-9a-f]{8}$/)
    .nullable(),
});
export type SinkSecretsResponse = z.infer<typeof SinkSecretsResponse>;

export const ErrorResponse = z.strictObject({ error: Token, detail: z.string().max(200).optional() });
export type ErrorResponse = z.infer<typeof ErrorResponse>;

export type SinkErrorCode =
  | "UNAUTHENTICATED"
  | "FORBIDDEN"
  | "RATE_LIMITED"
  | "BODY_TOO_LARGE"
  | "BAD_REQUEST"
  | "NOT_FOUND"
  | "METHOD_NOT_ALLOWED"
  | "LLM_CALL_CAP"
  | "LLM_SPEND_CAP"
  | "LLM_DISABLED"
  | "LLM_TIER_UNROUTABLE"
  // The chat's answer was not its JSON, or the outbound gate refused it; the detail names which (/v1/chat).
  | "LLM_UNAVAILABLE"
  // The console's chat caps (config llm.chat), per UTC day: calls, one person's calls, spend.
  | "CHAT_CALL_CAP"
  | "CHAT_ACTOR_CAP"
  | "CHAT_SPEND_CAP"
  | "REDACTION_FAILURE"
  | "UPSTREAM_FAILURE";

export const ERROR_STATUS: Readonly<Record<SinkErrorCode, number>> = {
  UNAUTHENTICATED: 401,
  FORBIDDEN: 403,
  RATE_LIMITED: 429,
  BODY_TOO_LARGE: 413,
  BAD_REQUEST: 400,
  NOT_FOUND: 404,
  METHOD_NOT_ALLOWED: 405,
  LLM_CALL_CAP: 429,
  LLM_SPEND_CAP: 429,
  LLM_DISABLED: 503,
  LLM_TIER_UNROUTABLE: 503,
  LLM_UNAVAILABLE: 502,
  CHAT_CALL_CAP: 429,
  CHAT_ACTOR_CAP: 429,
  CHAT_SPEND_CAP: 429,
  REDACTION_FAILURE: 422,
  UPSTREAM_FAILURE: 502,
};

export class SinkError extends Error {
  readonly status: number;
  constructor(
    readonly code: SinkErrorCode,
    readonly detail?: string,
  ) {
    super(detail === undefined ? code : `${code}: ${detail}`);
    this.name = "SinkError";
    this.status = ERROR_STATUS[code];
  }
}
