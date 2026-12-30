import { createHash } from "node:crypto";
import type { AgentBudget } from "../../agent/ceilings.js";
import { isUnsentCall } from "../../agent/credentials.js";
import type { ChoiceRef } from "../../authority/kernel/policykeys/model-target.js";
import {
  AGENT_DENIED_CODES,
  AgentCallError,
  type BedrockRuntimeClient,
  type ConverseInput,
  type ConverseReply,
  MAX_TOKENS_CEILING,
} from "../../awslite/svc/bedrock-runtime.js";
import { converseInputTokens } from "../../llm/bedrock.js";
import { CHARS_PER_TOKEN } from "../../llm/tiers.js";
import { modelLabel } from "../../model/model-choice.js";
import type { SignedModelRoute } from "../../model/scanner-route.js";
import {
  expiredProbe,
  type LanePause,
  measured,
  PROBE_LEASE_MS,
  reserveMaximum,
  type SignedLaneState,
  utcLaneDay,
} from "./signed-model-state.js";

type Purpose = "probe" | "investigation";
type Outcome = "attempted" | "success" | "denied" | "invalid-schema" | "throttled" | "unknown";

export interface ModelInvocation {
  readonly v: 1;
  readonly invocationId: string;
  readonly runId: string;
  readonly choice: ChoiceRef;
  readonly purpose: Purpose;
  readonly attempt: number;
  readonly selectedId: string;
  readonly profileArn: string | null;
  readonly sourceRegion: string;
  readonly modelArn: null;
  readonly modelVersion: null;
  readonly maker: string | null;
  readonly processingRegion: null;
  readonly measurement: { readonly kind: "customer-unmeasured" | "warden-measured" };
  readonly scope: { readonly kind: "exact" };
  readonly requestId: string | null;
  readonly outcome: Outcome;
  readonly at: string;
  /** On the terminal record only: milliseconds from sending the request to its answer, measured by the scanner. */
  readonly durationMs?: number;
}

const denial: ReadonlySet<string> = new Set(AGENT_DENIED_CODES);
const probeSchema = {
  type: "object",
  properties: { status: { enum: ["ready"] } },
  required: ["status"],
  additionalProperties: false,
} as const;

export class LanePaused extends AgentCallError {
  constructor(
    readonly reason: LanePause,
    readonly sent = false,
  ) {
    super("AGENT_PROVIDER_ERROR", null, null, sent ? 1 : 0);
    this.message = `investigation lane paused: ${reason}`;
  }
}

// Bedrock answers 429 without running the call, so a throttled call may be made again. The waits double from 1 to 2
// seconds up to 4 to 8, jittered so that lanes throttled together do not return together.
const THROTTLE_TRIES = { probe: 3, investigation: 4 } as const;
const throttleWaitMs = (attempt: number, random: number): number => 1000 * 2 ** (attempt - 1) * (1 + random);

const unused = { input: 0, output: 0, microusd: 0 };
type Delivery = { sent: boolean; reply?: ConverseReply };

class TransientProviderFailure extends Error {}

function stateOf(error: unknown): "denied" | "throttled" | "unknown" {
  if (error instanceof AgentCallError) {
    if (denial.has(error.code)) return "denied";
    if (error.code === "AGENT_THROTTLED") return "throttled";
  }
  return "unknown";
}

interface SignedLaneRuntime {
  readonly route: SignedModelRoute;
  readonly state: SignedLaneState;
  readonly budget: AgentBudget;
  readonly client: BedrockRuntimeClient & { routeCurrent?(): Promise<boolean> };
  readonly now: () => number;
  readonly runId: string;
  readonly record: (event: ModelInvocation) => Promise<void>;
  readonly pause: (reason: LanePause) => void;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly random?: () => number;
}

export function signedLaneClient(input: SignedLaneRuntime): BedrockRuntimeClient & { probe(): Promise<void> } {
  const { state, now, route } = input;
  const { ref, target } = route.choice;
  const { caps } = target;
  const measurement: ModelInvocation["measurement"] = {
    kind: modelLabel(ref.lane, target) === "Measured by Warden" ? "warden-measured" : "customer-unmeasured",
  };
  const sleep = input.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const random = input.random ?? Math.random;
  let work = 0;
  let paused: LanePause | null = null;

  function pause(reason: LanePause, sent = false): never {
    paused = reason;
    input.pause(reason);
    throw new LanePaused(reason, sent);
  }

  async function attempt(
    request: ConverseInput,
    purpose: Purpose,
    key: number,
    attempt: number,
    at: number,
    maximumInput: number,
    delivery: Delivery,
  ): Promise<ConverseReply> {
    const day = utcLaneDay(at);
    const hold = reserveMaximum(caps, maximumInput, request.maxTokens);
    if (purpose !== "probe") {
      if (input.client.routeCurrent !== undefined && !(await input.client.routeCurrent())) return pause("route");
      const refused = await state.reserve(day, caps, hold);
      if (refused !== null) return pause(refused);
    }
    const invocationId = createHash("sha256")
      .update(JSON.stringify([input.runId, ref.revision, key, purpose, attempt]))
      .digest("hex");
    const common = {
      v: 1,
      invocationId,
      runId: input.runId,
      choice: ref,
      purpose,
      attempt,
      selectedId: target.invokeId,
      profileArn: target.kind === "system-profile" || target.kind === "application-profile" ? target.directArn : null,
      sourceRegion: target.sourceRegion,
      modelArn: null,
      modelVersion: null,
      maker: target.maker,
      processingRegion: null,
      measurement,
      scope: { kind: "exact" },
      at: new Date(at).toISOString(),
    } as const;
    try {
      await input.record({ ...common, requestId: null, outcome: "attempted" });
    } catch (error) {
      await state.settle(day, hold, unused);
      throw error;
    }
    const sent = now();
    if (purpose === "probe" && sent - at + target.probe.timeoutMs >= PROBE_LEASE_MS) {
      await state.settle(day, hold, unused);
      throw new LanePaused("pending");
    }
    const took = (): number => Math.max(0, now() - sent);
    let reply: ConverseReply;
    try {
      reply = await input.client.converse(request);
      delivery.sent = true;
      delivery.reply = reply;
    } catch (error) {
      // The provider's own time ends at its rejection: settling the budget after it is the scanner's, not Bedrock's.
      const durationMs = took();
      const outcome = stateOf(error);
      const unsent = isUnsentCall(error);
      if (!unsent) delivery.sent = true;
      if (unsent || outcome !== "unknown") await state.settle(day, hold, unused);
      await input.record({ ...common, requestId: null, outcome, durationMs });
      if (!unsent && purpose === "investigation" && outcome === "unknown") throw new TransientProviderFailure();
      throw error;
    }
    const durationMs = took();
    const usage = measured(caps, {
      input: reply.usage.inputTokens,
      output: reply.usage.outputTokens,
      cacheRead: reply.usage.cacheReadInputTokens,
      cacheWrite: reply.usage.cacheWriteInputTokens,
    });
    await state.settle(day, hold, usage);
    const valid =
      reply.attempts === 1 &&
      reply.stopReason === "tool_use" &&
      reply.turnStatus === "ok" &&
      reply.turn !== null &&
      reply.turnId !== null &&
      (purpose !== "probe" || (Object.keys(reply.turn).length === 1 && reply.turn.status === "ready"));
    const overBudget = usage.input > hold.input || usage.output > hold.output || usage.microusd > hold.microusd;
    if (overBudget) await state.pauseDay(day, "budget");
    await input.record({
      ...common,
      requestId: reply.requestId,
      outcome: valid ? "success" : "invalid-schema",
      durationMs,
    });
    if (!valid && purpose === "probe") throw new LanePaused("invalid-schema", true);
    if (overBudget) throw new LanePaused("budget", true);
    return valid
      ? reply
      : { ...reply, turn: null, turnStatus: reply.turnStatus === "ok" ? "unreadable" : reply.turnStatus };
  }

  async function probe() {
    const existing = await state.probe();
    if (existing?.status === "ready") return;
    if (existing !== null && !expiredProbe(existing, now())) {
      if (existing.status === "pending")
        return pause(now() - existing.at >= target.probe.timeoutMs ? "unknown" : "pending");
      // A budget pause still carries a valid structured probe result into the next day.
      if (existing.status === "budget" && utcLaneDay(now()) > utcLaneDay(existing.at)) return;
      return pause(existing.status);
    }
    if (input.client.routeCurrent !== undefined && !(await input.client.routeCurrent())) return pause("route");
    const at = now();
    const request: ConverseInput = {
      purpose: "probe",
      modelId: target.invokeId,
      mode: "tool",
      schema: probeSchema,
      system: [{ kind: "text", text: "Return the status ready using the supplied function." }],
      messages: [{ role: "user", content: [{ kind: "text", text: "Ready?" }] }],
      maxTokens: Math.min(caps.maxOut, target.probe.maxOut),
    };
    const day = utcLaneDay(at);
    const maximum = Math.min(caps.maxIn, target.probe.maxIn);
    const probeBytes =
      Buffer.byteLength(JSON.stringify(probeSchema)) +
      Buffer.byteLength("Return the status ready using the supplied function.Ready?") +
      32;
    if (Math.ceil(probeBytes / CHARS_PER_TOKEN) > maximum) return pause("budget");
    // Investigations reserve through the job runtime. A new probe needs its own shared hold
    // before the durable claim so a refused budget never consumes the one allowed attempt.
    const shared = input.budget.reserveCall({
      role: ref.lane,
      model: target.invokeId,
      purpose: "probe",
      tokens_in: maximum,
      max_out: request.maxTokens,
    });
    if (!shared.ok) return pause("budget");
    let claimed = false;
    const delivery: Delivery = { sent: false };
    try {
      const hold = reserveMaximum(caps, maximum, request.maxTokens);
      const refused = await state.reserve(day, caps, hold);
      if (refused !== null) return pause(refused);
      try {
        claimed = await state.claimProbe(at, existing?.at);
      } finally {
        if (!claimed) await state.settle(day, hold, unused);
      }
      if (!claimed) return pause("pending");
      for (let n = 1; ; n++) {
        try {
          await attempt(request, "probe", 0, n, at, maximum, delivery);
          break;
        } catch (error) {
          if (stateOf(error) !== "throttled") throw error;
          if (n < THROTTLE_TRIES.probe) await sleep(throttleWaitMs(n, random()));
          // The claim stays pending, as nothing was learned about the model: it expires, and a later scan asks again.
          else return pause("transient", true);
          // The throttled attempt gave back its hold.
          const again = await state.reserve(day, caps, hold);
          if (again !== null) return pause(again, true);
        }
      }
    } catch (error) {
      if (!claimed) throw error;
      if (paused !== null) throw error;
      if (error instanceof LanePaused && error.reason === "pending") return pause("pending");
      const status =
        error instanceof LanePaused && (error.reason === "invalid-schema" || error.reason === "budget")
          ? error.reason
          : stateOf(error);
      // Only throttled attempts are retried above, so this is a definite refusal or an outcome that is not known.
      const terminal = status === "throttled" ? "unknown" : status;
      await state.finishProbe(at, terminal);
      return pause(error instanceof LanePaused ? error.reason : terminal);
    } finally {
      if (delivery.reply) input.budget.reconcileReply(shared.hold, delivery.reply.usage);
      else if (delivery.sent) input.budget.abandon(shared.hold);
      else input.budget.cancel(shared.hold);
    }
    await state.finishProbe(at, "ready");
  }

  return {
    async probe() {
      if (paused !== null) return pause(paused);
      try {
        await probe();
      } catch (error) {
        if (error instanceof LanePaused) throw error;
        return pause("transient");
      }
    },
    async converse(request) {
      if (paused !== null) return pause(paused);
      if (request.modelId !== target.invokeId || request.mode !== "tool" || request.purpose !== undefined)
        return pause("route");
      const delivery: Delivery = { sent: false };
      try {
        // A model that can answer the probe need not implement prompt caching. Use the same tool-only
        // feature set on the investigation, including turns that carry previous tool results.
        const sized: ConverseInput = {
          ...request,
          system: request.system.filter((block) => block.kind !== "cache"),
          messages: request.messages.map((message) => ({
            ...message,
            content: message.content.filter((block) => block.kind !== "cache"),
          })),
          cacheTool: false,
          maxTokens: Math.min(request.maxTokens, caps.maxOut, MAX_TOKENS_CEILING),
        };
        if (converseInputTokens(sized) > caps.maxIn)
          throw new AgentCallError("AGENT_PROVIDER_ERROR", "PayloadTooLarge", null, 0);
        await probe();
        const key = ++work;
        for (let n = 1; ; n++) {
          const at = now();
          try {
            return await attempt(sized, "investigation", key, n, at, caps.maxIn, delivery);
          } catch (error) {
            if (error instanceof TransientProviderFailure) {
              await state.recordTransient(utcLaneDay(at));
              return pause("transient", delivery.sent);
            }
            const status = error instanceof LanePaused ? error.reason : stateOf(error);
            if (stateOf(error) === "throttled") {
              // Still throttled after the last wait: the lane rests for this run, and the next run tries it again.
              if (n >= THROTTLE_TRIES.investigation) return pause("transient", delivery.sent);
              await sleep(throttleWaitMs(n, random()));
              continue;
            }
            if (status === "denied") await state.pauseRevision(status);
            return pause(status === "unknown" && !(error instanceof LanePaused) ? "transient" : status, delivery.sent);
          }
        }
      } catch (error) {
        if (error instanceof AgentCallError) throw error;
        return pause("transient", delivery.sent);
      }
    },
  };
}
