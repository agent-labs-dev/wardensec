import { describe, expect, it } from "vitest";
import type { AgentPolicy } from "../agent/policy.js";
import {
  AGENT_DENIED_CODES,
  AgentCallError,
  type AgentDeniedCode,
  type BedrockRuntimeClient,
  type ConverseInput,
  type ConverseReply,
} from "../awslite/svc/bedrock-runtime.js";
import { modelsLock } from "../model/__fixtures__/samples.js";
import { DEFAULT_AGENT_CEILINGS, type ModelsLock } from "../model/config.js";
import { BEDROCK_PROVIDER_NAME, BedrockProvider, modelFor } from "./bedrock.js";
import { sealProjection } from "./project.js";
import { tierPrompt } from "./prompts.js";
import { type CompletionRequest, ProviderError } from "./provider.js";
import type { ModelPrices } from "./spend.js";
import { INPUT_KEY, JSON_SCHEMAS } from "./tiers.js";

// Every role calls Bedrock Converse in the customer's account through client.

const PRICES: ModelPrices = {
  v: 1,
  currency: "USD",
  per_tokens: 1_000_000,
  models: {
    "anthropic.model-a-v1:0": { as_of: "2026-10-19", input: 5, output: 25 },
    "openai.model-c-v1:0": { as_of: "2026-10-19", input: 1, output: 2 },
  },
};

function reply(patch: Partial<ConverseReply> = {}): ConverseReply {
  return {
    turn: { ranking: [] },
    turnStatus: "ok",
    turnId: "tool-1",
    stopReason: "tool_use",
    usage: {
      inputTokens: 1000,
      outputTokens: 200,
      totalTokens: 1200,
      cacheReadInputTokens: 300,
      cacheWriteInputTokens: 0,
    },
    latencyMs: 900,
    attempts: 1,
    requestId: "req-1",
    ...patch,
  };
}

function fakeClient(answer: () => Promise<ConverseReply> = () => Promise.resolve(reply())) {
  const calls: ConverseInput[] = [];
  const client: BedrockRuntimeClient = {
    converse: (input) => {
      calls.push(input);
      return answer();
    },
  };
  return { client, calls };
}

// The run's agent policy: the signed per-role choice over the home Region the gate derived the grant for.
function policy(
  models: AgentPolicy["models"] = {},
  home_region = "us-east-1",
  allow_global_profile = false,
): AgentPolicy {
  return { ceilings: DEFAULT_AGENT_CEILINGS, max_cases: 6, models, allow_global_profile, home_region, proposals: [] };
}

function request(tier: "t2" | "t3", attempt: CompletionRequest["attempt"] = "primary"): CompletionRequest {
  return {
    run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
    tier,
    system: tierPrompt(tier),
    user: sealProjection({ a: 1 }),
    attempt,
  };
}

function provider(client: BedrockRuntimeClient, lock: ModelsLock = modelsLock(), p: AgentPolicy = policy()) {
  return new BedrockProvider({ client, lock, prices: PRICES, promptLeakCanary: "ref-leak-1", policy: p });
}

const deniedWith = (code: AgentDeniedCode) => () =>
  Promise.reject(new AgentCallError(code, "AccessDeniedException", 403, 1));

describe("the Bedrock provider", () => {
  it("calls the lead role for T2 with the turn tool, the static prompt and the sealed payload, and counts list cost", async () => {
    const f = fakeClient();
    const out = await provider(f.client).complete(request("t2"));
    expect(f.calls).toHaveLength(1);
    const call = f.calls[0] as ConverseInput;
    expect(call.modelId).toBe("anthropic.model-a-v1:0");
    expect(call.mode).toBe("tool");
    expect(call.schema).toBe(JSON_SCHEMAS.t2);
    expect(call.maxTokens).toBe(modelsLock().roles.lead.max_out);
    expect(call.temperature).toBe(0);
    expect(call.system[0]).toMatchObject({ kind: "text" });
    expect(call.system[0]?.kind === "text" && call.system[0].text.includes("ref-leak-1")).toBe(true);
    expect(call.system[1]).toEqual({ kind: "cache" });
    expect(call.messages).toEqual([
      { role: "user", content: [{ kind: "text", text: JSON.stringify({ [INPUT_KEY]: { a: 1 } }) }] },
    ]);
    // Cache reads count at the full input price: 1,300 in, 200 out.
    expect(out).toEqual({
      output: { ranking: [] },
      model: "anthropic.model-a-v1:0",
      provider_name: BEDROCK_PROVIDER_NAME,
      upstream_id: "req-1",
      tokens_in: 1300,
      tokens_out: 200,
      usd: (1300 * 5 + 200 * 25) / 1_000_000,
      endpoint_drift: false,
      finish_reason: "tool_use",
    });
  });

  it("calls the refuter, a model of another maker, for T3; the fallback attempt calls the same resolved route", async () => {
    const f = fakeClient();
    await provider(f.client).complete(request("t3"));
    await provider(f.client).complete(request("t3", "fallback"));
    await provider(f.client).complete(request("t2", "fallback"));
    expect(f.calls.map((c) => c.system.some((b) => b.kind === "cache"))).toEqual([false, false, true]);
    // Never the role's second allow id: the gate grants one route per role.
    expect(f.calls.map((c) => c.modelId)).toEqual([
      "openai.model-c-v1:0",
      "openai.model-c-v1:0",
      "anthropic.model-a-v1:0",
    ]);
    const signed = fakeClient();
    const p = policy({ refuter: "mistral.model-d-v1:0" });
    await provider(signed.client, modelsLock(), p).complete(request("t3"));
    await provider(signed.client, modelsLock(), p).complete(request("t3", "fallback"));
    expect(signed.calls.map((c) => c.modelId)).toEqual(["mistral.model-d-v1:0", "mistral.model-d-v1:0"]);
  });

  it("takes the signed per-role choice, and never one off the role's allowlist", async () => {
    const f = fakeClient();
    await provider(f.client, modelsLock(), policy({ refuter: "mistral.model-d-v1:0" })).complete(request("t3"));
    expect(f.calls.map((c) => c.modelId)).toEqual(["mistral.model-d-v1:0"]);
    await expect(
      provider(f.client, modelsLock(), policy({ lead: "anthropic.model-zz-v1:0" })).complete(request("t2")),
    ).rejects.toMatchObject({ code: "LLM_TIER_UNROUTABLE" });
    expect(f.calls).toHaveLength(1);
  });

  it("resolves exactly the route the run resolves for each role", () => {
    const lock = modelsLock();
    for (const p of [policy(), policy({ lead: "anthropic.model-b-v1:0", refuter: "off" }), policy({}, "af-south-1")]) {
      const bp = provider(fakeClient().client, lock, p);
      for (const role of ["lead", "triage", "hunt", "refuter"] as const) {
        const route = modelFor(p, lock, role);
        if (route === null) expect(() => bp.modelFor(role)).toThrow(ProviderError);
        else expect(bp.modelFor(role)).toBe(route);
      }
    }
  });

  it("with no resolved route refuses with LLM_TIER_UNROUTABLE on every attempt and never calls Converse", async () => {
    const f = fakeClient();
    // Signed off; a signed id off the lock; no route to the preferred model from the home Region (the second allow id
    // is served there, and is still never called).
    const lock = modelsLock();
    lock.serving["anthropic.model-a-v1:0"] = {
      ...(lock.serving["anthropic.model-a-v1:0"] as ModelsLock["serving"][string]),
      on_demand: ["eu-west-1"],
    };
    const cases: [ModelsLock, AgentPolicy][] = [
      [modelsLock(), policy({ lead: "off" })],
      [modelsLock(), policy({ lead: "anthropic.model-zz-v1:0" })],
      [modelsLock(), policy({}, "af-south-1")],
      [lock, policy()],
    ];
    for (const [l, p] of cases) {
      for (const attempt of ["primary", "repair", "fallback"] as const) {
        await expect(provider(f.client, l, p).complete(request("t2", attempt))).rejects.toMatchObject({
          code: "LLM_TIER_UNROUTABLE",
        });
      }
    }
    expect(f.calls).toEqual([]);
  });

  it("never retries an AccessDenied: a later attempt on the same route refuses with its code and makes no call", async () => {
    for (const code of AGENT_DENIED_CODES) {
      const f = fakeClient(deniedWith(code));
      const bp = provider(f.client);
      for (const attempt of ["primary", "repair", "fallback"] as const) {
        await expect(bp.complete(request("t2", attempt))).rejects.toMatchObject({
          code: "LLM_UNAVAILABLE",
          message: code,
        });
      }
      expect(f.calls.map((c) => c.modelId)).toEqual(["anthropic.model-a-v1:0"]);
      // Another role's route was never refused: it is still called.
      await bp.complete(request("t3")).catch(() => undefined);
      expect(f.calls.map((c) => c.modelId)).toEqual(["anthropic.model-a-v1:0", "openai.model-c-v1:0"]);
    }
  });

  it("retries the same route once on the fallback attempt after an error that is not an AccessDenied", async () => {
    let n = 0;
    const f = fakeClient(() =>
      n++ === 0
        ? Promise.reject(new AgentCallError("AGENT_THROTTLED", "ThrottlingException", 429, 3))
        : Promise.resolve(reply()),
    );
    const bp = provider(f.client);
    await expect(bp.complete(request("t2"))).rejects.toMatchObject({ message: "AGENT_THROTTLED" });
    const out = await bp.complete(request("t2", "fallback"));
    expect(out.model).toBe("anthropic.model-a-v1:0");
    expect(f.calls.map((c) => c.modelId)).toEqual(["anthropic.model-a-v1:0", "anthropic.model-a-v1:0"]);
  });

  it("checks the refuter's maker against the drafting roles' resolved routes only, never their allow ids", async () => {
    // The lead's second allow id shares the refuter's maker, but the lead's route is its first: the refuter is called.
    const lock = modelsLock();
    lock.roles.lead.allow = ["anthropic.model-a-v1:0", "openai.model-c-v1:0"];
    const f = fakeClient();
    await provider(f.client, lock).complete(request("t3"));
    expect(f.calls.map((c) => c.modelId)).toEqual(["openai.model-c-v1:0"]);
    // A drafting role signed off drafts nothing.
    await provider(f.client, lock, policy({ hunt: "off", lead: "off" })).complete(request("t3"));
    expect(f.calls).toHaveLength(2);
    // A drafting role whose resolved route is the refuter's maker: refused before any call.
    await expect(
      provider(f.client, lock, policy({ lead: "openai.model-c-v1:0" })).complete(request("t3")),
    ).rejects.toMatchObject({ code: "AGENT_REFUTER_SAME_MAKER" });
    expect(f.calls).toHaveLength(2);
  });

  it("refuses a refuter that shares a maker with a drafting role before any call: AGENT_REFUTER_SAME_MAKER", async () => {
    const f = fakeClient();
    // A lock the schema would refuse, as a hand-edited genesis choice could still produce.
    const lock = structuredClone(modelsLock());
    lock.roles.refuter.allow = ["anthropic.model-h-v1:0"];
    await expect(provider(f.client, lock).complete(request("t3"))).rejects.toMatchObject({
      code: "AGENT_REFUTER_SAME_MAKER",
    });
    const unknownMaker = structuredClone(modelsLock());
    unknownMaker.roles.refuter.allow = ["acme.model-q-v1:0"];
    await expect(provider(f.client, unknownMaker).complete(request("t3"))).rejects.toBeInstanceOf(ProviderError);
    expect(f.calls).toEqual([]);
  });

  it("fails closed: a Converse error is LLM_UNAVAILABLE with its closed code; no turn is a null output", async () => {
    const denied = fakeClient(() =>
      Promise.reject(new AgentCallError("AGENT_NO_ACCESS", "AccessDeniedException", 403, 1)),
    );
    await expect(provider(denied.client).complete(request("t2"))).rejects.toMatchObject({
      code: "LLM_UNAVAILABLE",
      message: "AGENT_NO_ACCESS",
    });
    const odd = fakeClient(() => Promise.reject(new Error("socket hang up")));
    await expect(provider(odd.client).complete(request("t2"))).rejects.toMatchObject({
      message: "AGENT_PROVIDER_ERROR",
    });
    const missing = fakeClient(() => Promise.resolve(reply({ turn: null, turnStatus: "missing", requestId: null })));
    const out = await provider(missing.client).complete(request("t2"));
    expect(out.output).toBeNull();
    expect(out.upstream_id).toBe("unknown");
  });

  it("checks the fence before a byte leaves", async () => {
    const f = fakeClient();
    const forged = { ...request("t2"), user: JSON.parse(JSON.stringify(request("t2").user)) } as CompletionRequest;
    await expect(provider(f.client).complete(forged)).rejects.toThrow();
    expect(f.calls).toEqual([]);
  });
});
