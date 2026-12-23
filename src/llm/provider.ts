import type { ModelSlug } from "../model/ledger.js";
import type { RunId } from "../model/primitives.js";
import { FenceError, SealedPayload, StaticPrompt } from "../quarantine/types.js";
import type { TierId } from "./tiers.js";

// The provider seam.

export type Attempt = "primary" | "repair" | "fallback";

// The system turn is a StaticPrompt (only src/llm/prompts.ts makes one) and the user turn a SealedPayload (only
// src/llm/project.ts seals one): no string reaches a model any other way.
export interface CompletionRequest {
  run_id: RunId;
  tier: TierId;
  system: StaticPrompt;
  user: SealedPayload;
  attempt: Attempt;
}

// The run-time half of the fence: a cast or a JSON round trip erases a type, so every provider checks the private
// brands before a byte leaves.
export function assertFenced(request: CompletionRequest): void {
  if (!StaticPrompt.is(request.system)) throw new FenceError("the system turn");
  if (!SealedPayload.is(request.user)) throw new FenceError("the user turn");
}

export interface CompletionResponse {
  // How the content ended and how much of it there was, for the log line: a cap and a bad answer look the same to the
  // gate and are fixed differently.
  finish_reason?: string;
  content_chars?: number;
  reasoning_tokens?: number;
  // Parsed JSON from the model; the gate decides whether it is anything.
  output: unknown;
  model: ModelSlug;
  provider_name: string;
  upstream_id: string;
  tokens_in: number;
  tokens_out: number;
  usd: number;
  // provider_name != pinned (LLM_ENDPOINT_DRIFT); the call is still gated, the ledger records it.
  endpoint_drift: boolean;
}

// LLM_PAYLOAD_TOO_LARGE is raised by the scanner's own client before any call is made (the sink would 413 it); the
// stage does not charge a call for it and does not climb the ladder, since the payload will not shrink.
export type ProviderFailure =
  | "LLM_UNAVAILABLE"
  | "LLM_SPEND_CAP"
  | "LLM_CALL_CAP"
  | "LLM_TIER_UNROUTABLE"
  | "LLM_PAYLOAD_TOO_LARGE"
  // The refuter's model shares a maker with a drafting role; it is never called.
  | "AGENT_REFUTER_SAME_MAKER";

export class ProviderError extends Error {
  constructor(
    readonly code: ProviderFailure,
    message?: string,
  ) {
    super(message ?? code);
    this.name = "ProviderError";
  }
}

export interface LlmProvider {
  complete(request: CompletionRequest): Promise<CompletionResponse>;
}

export type FakeStep =
  | { output: unknown; usd?: number; provider_name?: string }
  | { fail: ProviderFailure; detail?: string };

// Scripted responses in order; records every request so tests can assert the ladder.
export class FakeProvider implements LlmProvider {
  readonly requests: CompletionRequest[] = [];
  private readonly steps: FakeStep[];

  constructor(steps: readonly FakeStep[]) {
    this.steps = [...steps];
  }

  complete(request: CompletionRequest): Promise<CompletionResponse> {
    assertFenced(request);
    this.requests.push(request);
    const step = this.steps.shift();
    if (step === undefined) return Promise.reject(new ProviderError("LLM_UNAVAILABLE", "fake: no scripted response"));
    if ("fail" in step) return Promise.reject(new ProviderError(step.fail, step.detail));
    return Promise.resolve({
      output: step.output,
      model: request.attempt === "fallback" ? "vendor-a/model-b" : "vendor-a/model",
      provider_name: step.provider_name ?? "p1",
      upstream_id: `gen-${this.requests.length}`,
      tokens_in: request.user.json.length / 4,
      tokens_out: JSON.stringify(step.output).length / 4,
      usd: step.usd ?? 0.1,
      endpoint_drift: step.provider_name !== undefined && step.provider_name !== "p1",
    });
  }
}

// llm.enabled=false or no router key: every call fails closed.
export class DisabledProvider implements LlmProvider {
  complete(): Promise<CompletionResponse> {
    return Promise.reject(new ProviderError("LLM_UNAVAILABLE", "model layer disabled"));
  }
}
