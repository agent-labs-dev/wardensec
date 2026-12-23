import type { AgentPolicy } from "../agent/policy.js";
import type { JsonObjectInput } from "../awslite/json.js";
import {
  AGENT_DENIED_CODES,
  AgentCallError,
  type AgentErrorCode,
  agentErrorCode,
  type BedrockRuntimeClient,
  type ConverseInput,
  type TurnMode,
} from "../awslite/svc/bedrock-runtime.js";
import { lockAllows, preferredRoute } from "../model/bedrock-serving.js";
import { DRAFTING_ROLES, type ModelRole, type ModelsLock, makerOf } from "../model/config.js";
import { baseModelId } from "../model/makers.js";
import { Token } from "../model/primitives.js";
import { promptText } from "./prompts.js";
import {
  assertFenced,
  type CompletionRequest,
  type CompletionResponse,
  type LlmProvider,
  ProviderError,
} from "./provider.js";
import { listCostUsd, type ModelPrices } from "./spend.js";
import { CHARS_PER_TOKEN, INPUT_KEY, JSON_SCHEMAS, ROLE_OF_TIER } from "./tiers.js";

// The Bedrock provider: every role's call goes through Bedrock Converse in the customer's own account, through client.

export const BEDROCK_PROVIDER_NAME = "bedrock";

// Only the pinned drafting models with a known caching route receive cache points.
export function cachePointsFor(model: string, lock: ModelsLock) {
  return makerOf(model) === "anthropic" &&
    DRAFTING_ROLES.some((role) => lock.roles[role].allow.includes(baseModelId(model)))
    ? [{ kind: "cache" as const }]
    : [];
}

// Bound dense UTF-8 separately from the character estimate. All callers size the same serialized fields.
export function converseInputTokens({ system, messages, schema }: ConverseInput): number {
  const sent = JSON.stringify({ system, messages, schema });
  return Math.max(Math.ceil(sent.length / CHARS_PER_TOKEN), Math.ceil(Buffer.byteLength(sent) / 4));
}

/**
 * The id a role calls, or null when it does not run: signed `off`, a signed id off the lock, or no signed choice and
 * no route to the preferred model from the home region. An unsigned role takes exactly the route the gate grants for
 * it (src/gate/derived/agent-models.ts), so a role the hub may call is never left off, nor called by another id.
 */
export function modelFor(policy: AgentPolicy, lock: ModelsLock, role: ModelRole): string | null {
  if (policy.signedModels !== undefined) return policy.signedModels[role] ?? null;
  const m = policy.models[role];
  if (m === "off") return null;
  if (m === undefined) {
    const preferred = lock.roles[role].allow[0];
    if (preferred === undefined) return null;
    const route = preferredRoute(lock.serving, preferred, policy.home_region, policy.allow_global_profile);
    return route.ok ? route.route.invoke : null;
  }
  return lockAllows(lock, role, m, policy.allow_global_profile) ? m : null;
}

const DENIED: ReadonlySet<AgentErrorCode> = new Set(AGENT_DENIED_CODES);

export interface BedrockProviderOptions {
  client: BedrockRuntimeClient;
  lock: ModelsLock;
  // The price list (src/llm/spend.ts loadModelPrices); null counts every call at zero list cost, which the build never
  // ships (lockProblems refuses an unpriced id).
  prices: ModelPrices | null;
  // The run's prompt-leak canary, put into the static system prompt.
  promptLeakCanary: string;
  // The run's agent policy: the signed per-role choice, the home Region and the global-profile signature modelFor
  // resolves each role's one route from.
  policy: AgentPolicy;
  // How each model answers: "tool" (forced tool choice) unless the install probe recorded "text" for it.
  modes?: Readonly<Record<string, TurnMode>>;
}

export class BedrockProvider implements LlmProvider {
  // Routes Bedrock refused with an AccessDenied, by their closed code: every later attempt on one fails the same way, so
  // it is refused here and never reaches Converse again.
  private readonly denied = new Map<string, AgentErrorCode>();

  constructor(private readonly opts: BedrockProviderOptions) {}

  // The one route a role calls, on every attempt: the route the run resolved for it, or a refusal. No other id of the
  // role's allowlist is ever called; the gate grants exactly this one.
  modelFor(role: ModelRole): string {
    const route = modelFor(this.opts.policy, this.opts.lock, role);
    if (route === null) throw new ProviderError("LLM_TIER_UNROUTABLE", `${role}: no route resolved for the role`);
    return route;
  }

  // The refuter never shares a maker with a model that drafts: the drafting roles' resolved routes, the only ids
  // that draft. The lock's schema already refuses such an allowlist; this holds the line for a signed choice too, at the
  // moment of the call.
  private assertRefuterMaker(id: string): void {
    const maker = makerOf(id);
    const drafters = new Set(
      DRAFTING_ROLES.flatMap((r) => modelFor(this.opts.policy, this.opts.lock, r) ?? []).map((m) => makerOf(m)),
    );
    if (maker === null || drafters.has(maker)) {
      throw new ProviderError("AGENT_REFUTER_SAME_MAKER", "the refuter's maker drafts too");
    }
  }

  async complete(request: CompletionRequest): Promise<CompletionResponse> {
    assertFenced(request);
    const role = ROLE_OF_TIER[request.tier];
    // The fallback attempt calls the same route again: a second route would be one the gate never granted.
    const modelId = this.modelFor(role);
    if (role === "refuter") this.assertRefuterMaker(modelId);
    const refused = this.denied.get(modelId);
    if (refused !== undefined) throw new ProviderError("LLM_UNAVAILABLE", refused);
    const spec = this.opts.lock.roles[role];
    let reply: Awaited<ReturnType<BedrockRuntimeClient["converse"]>>;
    try {
      reply = await this.opts.client.converse({
        modelId,
        mode: this.opts.modes?.[modelId] ?? "tool",
        schema: JSON_SCHEMAS[request.tier] as JsonObjectInput,
        system: [
          { kind: "text", text: promptText(request.system, this.opts.promptLeakCanary) },
          ...cachePointsFor(modelId, this.opts.lock),
        ],
        messages: [
          { role: "user", content: [{ kind: "text", text: `{${JSON.stringify(INPUT_KEY)}:${request.user.json}}` }] },
        ],
        maxTokens: spec.max_out,
        temperature: 0,
      });
    } catch (e) {
      // The closed AGENT_* code is the detail; a model the account cannot call is unavailable, never a retry storm.
      const code = e instanceof AgentCallError ? e.code : agentErrorCode(e);
      if (DENIED.has(code)) this.denied.set(modelId, code);
      throw new ProviderError("LLM_UNAVAILABLE", code);
    }
    const u = reply.usage;
    // Cache reads and writes are counted at the full input price: an over-count only ever tightens a cap.
    const tokens_in = u.inputTokens + u.cacheReadInputTokens + u.cacheWriteInputTokens;
    const tokens_out = u.outputTokens;
    const usd =
      this.opts.prices === null ? 0 : (listCostUsd(this.opts.prices, { model: modelId, tokens_in, tokens_out }) ?? 0);
    const upstream = Token.safeParse(reply.requestId);
    return {
      output: reply.turnStatus === "ok" ? reply.turn : null,
      model: modelId,
      provider_name: BEDROCK_PROVIDER_NAME,
      upstream_id: upstream.success ? upstream.data : "unknown",
      tokens_in,
      tokens_out,
      usd,
      // The call is signed for the account's own Bedrock endpoint: there is no other provider to drift to.
      endpoint_drift: false,
      finish_reason: reply.stopReason,
    };
  }
}
