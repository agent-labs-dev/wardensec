import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { AgentBudget } from "../../agent/ceilings.js";
import { RefuterReply } from "../../agent/refute.js";
import { turnJsonSchema } from "../../agent/runtime.js";
import { AGENT_MODEL_ALLOW } from "../../authority/kernel/policykeys/intel.js";
import {
  choiceGeneration,
  type Lane,
  type ModelTargetV1,
  modelTargetRevision,
} from "../../authority/kernel/policykeys/model-target.js";
import { AgentCallError, type ConverseInput, type ConverseReply } from "../../awslite/svc/bedrock-runtime.js";
import { agentSystemText, refuterSystemText } from "../../llm/prompts.js";
import { CHARS_PER_TOKEN, MAX_PRICE } from "../../llm/tiers.js";
import { modelsLock } from "../../model/__fixtures__/samples.js";
import { DEFAULT_AGENT_CEILINGS } from "../../model/config.js";
import { MODEL_DEFAULTS } from "../../model/model-choice.js";
import { InstanceId } from "../../model/primitives.js";
import { laneEndpointPolicy, modelLaneValues, renderSignedModelRoute } from "../../model/scanner-route.js";
import { StateError } from "../../state/errors.js";
import type { StateStore } from "../../state/s3.js";
import { Fake, jsonAnswer, serviceOptions } from "../../testing/__fixtures__/awslite-fake.js";
import { MODEL_HUB, MODEL_READS, signedModelHost, signedModelReadback } from "../__fixtures__/signed-models.js";
import { openSignedModelClients } from "./signed-model-ports.js";
import { LanePaused, type ModelInvocation, signedLaneClient } from "./signed-model-runtime.js";
import { PROBE_LEASE_MS, signedLaneState, signedLaneUsage } from "./signed-model-state.js";

const installId = "test-install";
const account = "123456789012";
const region = "us-east-1";
const model = "example.customer-model-v1:0";
const nextDay = 86_400_000;
const now = Date.parse("2026-01-01T12:00:00.000Z");

function stored() {
  let bump = 0;
  const all = new Map<string, { bytes: Uint8Array; etag: string }>();
  const state: Pick<StateStore, "scope" | "getBytesWithEtag" | "putBytesConditional"> = {
    scope: InstanceId.parse(installId),
    getBytesWithEtag: (key) => Promise.resolve(all.get(key) ?? null),
    putBytesConditional: (key, bytes, _contentType, cond) => {
      const prior = all.get(key);
      if ("ifMatch" in cond ? prior?.etag !== cond.ifMatch : prior !== undefined)
        return Promise.reject(new StateError("STATE_PRECONDITION_FAILED", "test precondition"));
      all.set(key, { bytes, etag: String(++bump) });
      return Promise.resolve();
    },
  };
  return { state, all };
}

function fixture(
  dayIn = 32_768,
  state = stored(),
  lane: Lane = "triage",
  limits = { maxIn: 2048, maxOut: 128 },
  probeInput = 256,
  invokeId = model,
) {
  const arn = `arn:aws:bedrock:${region}::foundation-model/${invokeId}`;
  const content = {
    v: 1,
    before: null,
    ref: { lane, accountId: account, installId, generation: choiceGeneration(installId, account, 1) },
    target: {
      kind: "foundation",
      invokeId,
      directArn: arn,
      sourceRegion: region,
      backingModelArn: null,
      maker: null,
      geography: { kind: "fixed", regions: [region] },
      grants: [
        { action: "bedrock:InvokeModel", resources: [arn], profileArn: null, requestedRegion: null, scope: "exact" },
      ],
      caps: { ...limits, dayIn, dayOut: Math.max(1024, limits.maxOut * 2), price: { mode: "tokens-only" } },
      probe: { mode: "single-billed-attempt", maxIn: probeInput, maxOut: 64, timeoutMs: 15000 },
      globalConsent: false,
      wideConsentSha256: null,
    },
  } as const satisfies Omit<ModelTargetV1, "ref"> & { ref: Omit<ModelTargetV1["ref"], "revision"> };
  const choice: ModelTargetV1 = { ...content, ref: { ...content.ref, revision: modelTargetRevision(content) } };
  const rendered = renderSignedModelRoute(choice, { partition: "aws", region, account, installId });
  if (!rendered.ok) throw new Error(rendered.notRead);
  const events: ModelInvocation[] = [];
  const pause = vi.fn();
  const sleep = vi.fn((_ms: number) => Promise.resolve());
  const ports = {
    route: rendered.value,
    budget: new AgentBudget({
      lock: modelsLock(),
      ceilings: DEFAULT_AGENT_CEILINGS,
      prices: null,
      signedModels: { [lane]: invokeId },
      daySpend: { ok: true, day: new Date(now).toISOString().slice(0, 10), usd: 0, gb: 0, chats: new Map() },
      cases: [],
      runId: "test-run",
      runStartMs: now,
      clock: () => now,
    }),
    state: signedLaneState(state.state, choice.ref),
    now: () => now,
    runId: "test-run",
    pause,
    sleep,
    random: () => 0.5,
    record: (e: ModelInvocation) => {
      events.push(e);
      return Promise.resolve();
    },
  };
  const usage = () => signedLaneUsage(state.state, choice.ref, "2026-01-01");
  return { choice, ports, events, pause, sleep, state, usage };
}

const request: ConverseInput = {
  modelId: model,
  mode: "tool",
  schema: { type: "object", additionalProperties: false },
  system: [{ kind: "text", text: "Classify the finding by its supplied evidence." }],
  messages: [{ role: "user", content: [{ kind: "text", text: "Synthetic finding in the test account." }] }],
  maxTokens: 32,
};
function response(probe: boolean): ConverseReply {
  return {
    turn: probe ? { status: "ready" } : { disposition: "open" },
    turnStatus: "ok",
    turnId: "tool",
    stopReason: "tool_use",
    requestId: "test-provider-request",
    usage: { inputTokens: 20, outputTokens: 4, totalTokens: 24, cacheReadInputTokens: 0, cacheWriteInputTokens: 0 },
    latencyMs: 1,
    attempts: 1,
  };
}

describe("signed investigation lane requests", () => {
  it("settles a 400-token tool probe and clamps an older output limit at the transport boundary", async () => {
    const modelId = AGENT_MODEL_ALLOW.lead[0] as string;
    const f = fixture(3072, stored(), "lead", { maxIn: 2048, maxOut: 40_000 }, 1024, modelId);
    const probe = response(true);
    const send = vi.fn(async (r: ConverseInput) =>
      r.purpose === "probe"
        ? { ...probe, usage: { ...probe.usage, inputTokens: 400, totalTokens: 404 } }
        : response(false),
    );
    const lane = signedLaneClient({ ...f.ports, client: { converse: send } });
    await lane.converse({ ...request, modelId, maxTokens: 50_000 });
    expect(send.mock.calls.map(([r]) => r.maxTokens)).toEqual([64, 32_000]);
    expect(await f.ports.state.probe()).toMatchObject({ status: "ready" });
    expect(await f.usage()).toMatchObject({ input: 420, output: 8 });
    expect(f.ports.budget.snapshot().run).toMatchObject({ calls: 1, tokens: 404 });
    expect(f.pause).not.toHaveBeenCalled();
  });

  it.each(["triage", "refuter"] as const)(
    "admits the full %s schema after declining an oversized item",
    async (role) => {
      const limits = MODEL_DEFAULTS[role];
      const f = fixture(32_768, stored(), role, limits);
      const send = vi.fn(async (r: ConverseInput) => response(r.purpose === "probe"));
      const lane = signedLaneClient({ ...f.ports, client: { converse: send } });
      const { $schema: _drop, ...refuter } = z.toJSONSchema(RefuterReply, { reused: "ref" });
      const text = role === "triage" ? agentSystemText("triage", "canary") : refuterSystemText("canary");
      const turn = (body: string): ConverseInput => ({
        ...request,
        maxTokens: limits.maxOut,
        system: [{ kind: "text", text }],
        schema: role === "triage" ? turnJsonSchema("triage") : (refuter as ConverseInput["schema"]),
        messages: [{ role: "user", content: [{ kind: "text", text: body }] }],
      });
      await expect(lane.converse(turn("x".repeat(limits.maxIn * CHARS_PER_TOKEN)))).rejects.toMatchObject({
        attempts: 0,
      });
      const ordinary = turn(JSON.stringify({ evidence: "The role can read the named bucket. ".repeat(100) }));
      expect(Buffer.byteLength(JSON.stringify(ordinary))).toBeGreaterThan(limits.maxIn);
      await expect(lane.converse(ordinary)).resolves.toMatchObject({ turnStatus: "ok" });
      expect(send).toHaveBeenCalledTimes(2);
      expect(f.pause).not.toHaveBeenCalled();
    },
  );

  it.each([
    ["max_tokens", "ok"],
    ["refusal", "missing"],
    ["end_turn", "ok"],
    ["content_filtered", "missing"],
    ["tool_use", "unreadable"],
    ["guardrail_intervened", "ok"],
  ] as const)("drops one %s / %s reply and keeps the revision ready", async (stopReason, turnStatus) => {
    const f = fixture();
    const send = vi
      .fn(async () => response(false))
      .mockResolvedValueOnce(response(true))
      .mockResolvedValueOnce({ ...response(false), stopReason, turnStatus });
    const lane = signedLaneClient({ ...f.ports, client: { converse: send } });
    await expect(lane.converse(request)).resolves.toMatchObject({
      stopReason,
      turn: null,
      turnStatus: turnStatus === "ok" ? "unreadable" : turnStatus,
      usage: { inputTokens: 20, outputTokens: 4 },
    });
    expect(f.events.at(-1)).toMatchObject({ purpose: "investigation", outcome: "invalid-schema" });
    expect(await f.usage()).toMatchObject({ input: 40, output: 8 });
    expect(await f.ports.state.probe()).toMatchObject({ status: "ready" });
    await expect(lane.converse(request)).resolves.toMatchObject({ turnStatus: "ok" });
    expect(send).toHaveBeenCalledTimes(3);
    expect(f.pause).not.toHaveBeenCalled();
  });

  it("rejects only an oversized request and admits a larger-than-byte-limit prompt within the token estimate", async () => {
    const f = fixture();
    const send = vi.fn(async (r: ConverseInput) => response(r.purpose === "probe"));
    const lane = signedLaneClient({ ...f.ports, client: { converse: send } });
    const sized = (text: string): ConverseInput => ({ ...request, system: [{ kind: "text", text }] });
    await lane.probe();
    for (const text of ["a".repeat(4100), "界".repeat(3000)]) {
      await expect(lane.converse(sized(text))).rejects.toMatchObject({ attempts: 0, awsCode: "PayloadTooLarge" });
    }
    expect(await f.usage()).toMatchObject({ input: 20, output: 4 });
    await expect(lane.converse(sized("a".repeat(3000)))).resolves.toMatchObject({ turnStatus: "ok" });
    expect(f.pause).not.toHaveBeenCalled();
    expect(send).toHaveBeenCalledTimes(2);
  });

  it.each(["claim", "record", "credentials"])(
    "releases both probe reservations on a pre-send %s failure",
    async (failure) => {
      const f = fixture();
      const send = vi.fn(() => Promise.reject(new AgentCallError("AGENT_NO_ACCESS", null, null, 0)));
      if (failure === "claim") vi.spyOn(f.ports.state, "claimProbe").mockRejectedValueOnce(new Error("unavailable"));
      if (failure === "record") vi.spyOn(f.ports, "record").mockRejectedValueOnce(new LanePaused("unknown"));
      const lane = signedLaneClient({ ...f.ports, client: { converse: send } });
      await expect(lane.probe()).rejects.toMatchObject({ sent: false });
      expect(send).toHaveBeenCalledTimes(failure === "credentials" ? 1 : 0);
      expect(await f.usage()).toMatchObject({ input: 0, output: 0 });
      expect(f.ports.budget.snapshot()).toMatchObject({ inflight: 0, run: { usd: 0, tokens: 0, calls: 0 } });
    },
  );

  it.each(["write", "credentials", "route"])("releases an unsent investigation on a %s refusal", async (failure) => {
    const f = fixture();
    const send = vi
      .fn((): Promise<ConverseReply> => Promise.reject(new AgentCallError("AGENT_NO_ACCESS", null, null, 0)))
      .mockResolvedValueOnce(response(true));
    const current = vi.fn(async () => true);
    const record = vi.fn(f.ports.record);
    const lane = signedLaneClient({ ...f.ports, record, client: { converse: send, routeCurrent: current } });
    await lane.probe();
    if (failure === "write") record.mockRejectedValueOnce(new Error("unavailable"));
    if (failure === "route") current.mockResolvedValueOnce(false);
    await expect(lane.converse(request)).rejects.toMatchObject({ sent: false, attempts: 0 });
    expect(await f.usage()).toMatchObject({ input: 20, output: 4 });
    expect(send).toHaveBeenCalledTimes(failure === "credentials" ? 2 : 1);
  });

  it("persists investigation denial and distinguishes a sent call from the next refusal", async () => {
    const f = fixture();
    const send = vi
      .fn(async () => response(true))
      .mockResolvedValueOnce(response(true))
      .mockRejectedValueOnce(new AgentCallError("AGENT_DENIED_IDENTITY", null, 403, 1));
    const lane = signedLaneClient({ ...f.ports, client: { converse: send } });
    await expect(lane.converse(request)).rejects.toMatchObject({ reason: "denied", sent: true });
    await expect(lane.converse(request)).rejects.toMatchObject({ reason: "denied", sent: false });
    expect(await f.ports.state.probe()).toMatchObject({ status: "denied" });
    expect(send).toHaveBeenCalledTimes(2);
  });
  it("records the exact attempted model before sending and persists a successful probe across scanner restarts", async () => {
    const f = fixture();
    const send = vi.fn(async (call: ConverseInput) => {
      await Promise.resolve();
      expect(f.events.at(-1)).toMatchObject({ outcome: "attempted", selectedId: model, choice: f.choice.ref });
      expect(call.modelId).toBe(model);
      return response(call.purpose === "probe");
    });
    const first = signedLaneClient({ ...f.ports, client: { converse: send } });
    await expect(first.converse(request)).resolves.toMatchObject({ turn: { disposition: "open" } });
    const restarted = signedLaneClient({ ...f.ports, runId: "test-next-run", client: { converse: send } });
    await restarted.converse(request);
    expect(f.ports.budget.snapshot().run.calls).toBe(1);
    expect(f.ports.budget.snapshot().pool_usd).toBeCloseTo(
      (20 * MAX_PRICE.prompt + 4 * MAX_PRICE.completion) / 1e6,
      12,
    );
    expect(send.mock.calls.map(([r]) => r.purpose ?? "investigation")).toEqual([
      "probe",
      "investigation",
      "investigation",
    ]);
    expect(send.mock.calls[0]?.[0].messages).not.toEqual(request.messages);
    expect(f.events.map((e) => [e.purpose, e.outcome])).toEqual([
      ["probe", "attempted"],
      ["probe", "success"],
      ["investigation", "attempted"],
      ["investigation", "success"],
      ["investigation", "attempted"],
      ["investigation", "success"],
    ]);
    expect(f.events[3]).toMatchObject({
      selectedId: model,
      processingRegion: null,
      requestId: "test-provider-request",
    });
  });

  it.each([
    ["denied", new AgentCallError("AGENT_DENIED_UNNAMED", "AccessDeniedException", 403, 1)],
    ["unknown", new Error("connection ended before reading the answer")],
  ])("persists %s from the one probe attempt across redelivery", async (reason, error) => {
    const f = fixture();
    const send = vi.fn(() => Promise.reject(error));
    const open = () => signedLaneClient({ ...f.ports, client: { converse: send } });
    await expect(open().converse(request)).rejects.toMatchObject({ reason });
    await expect(open().converse(request)).rejects.toMatchObject({ reason });
    expect(send).toHaveBeenCalledTimes(1);
    expect(f.pause).toHaveBeenLastCalledWith(reason);
  });

  it.each([
    ["one timeout", new AgentCallError("AGENT_PROVIDER_ERROR", "NoAnswer", 0, 1), 1],
    ["repeated timeouts", new AgentCallError("AGENT_PROVIDER_ERROR", "NoAnswer", 0, 1), 2],
    ["service unavailable", new AgentCallError("AGENT_PROVIDER_ERROR", "ServiceUnavailable", 503, 1), 1],
  ])("recovers after %s on the next UTC day", async (_name, failure, count) => {
    const f = fixture();
    const investigate = vi.fn(async () => response(false));
    for (let i = 0; i < count; i++) investigate.mockRejectedValueOnce(failure);
    const send = vi.fn((r: ConverseInput) => (r.purpose === "probe" ? Promise.resolve(response(true)) : investigate()));
    const open = (at: number) => signedLaneClient({ ...f.ports, now: () => at, client: { converse: send } });
    for (let i = 0; i < count; i++)
      await expect(open(now).converse(request)).rejects.toMatchObject({ reason: "transient" });
    if (count === 2) await expect(open(now).converse(request)).rejects.toMatchObject({ reason: "transient" });
    expect(investigate).toHaveBeenCalledTimes(count);
    expect(await f.ports.state.probe()).toMatchObject({ status: "ready" });
    await expect(open(now + nextDay).converse(request)).resolves.toMatchObject({ turn: { disposition: "open" } });
    expect(send.mock.calls.filter(([r]) => r.purpose === "probe")).toHaveLength(1);
  });

  it.each(["contention", "read failure"] as const)("contains allowance %s to one scanner run", async (failure) => {
    const f = fixture();
    const send = vi.fn((r: ConverseInput) => Promise.resolve(response(r.purpose === "probe")));
    const open = () => signedLaneClient({ ...f.ports, client: { converse: send } });
    await open().probe();
    if (failure === "contention") {
      const writes = vi.spyOn(f.state.state, "putBytesConditional");
      for (let i = 0; i < 3; i++)
        writes.mockRejectedValueOnce(new StateError("STATE_PRECONDITION_FAILED", "test precondition"));
    } else {
      const read = f.state.state.getBytesWithEtag;
      vi.spyOn(f.state.state, "getBytesWithEtag")
        .mockImplementationOnce(read)
        .mockRejectedValueOnce(new Error("read failed"));
    }
    const run = open();
    await expect(run.converse(request)).rejects.toMatchObject({ reason: "transient" });
    await expect(run.converse(request)).rejects.toMatchObject({ reason: "transient" });
    expect(send).toHaveBeenCalledTimes(1);
    expect(await f.ports.state.probe()).toMatchObject({ status: "ready" });
    await expect(open().converse(request)).resolves.toMatchObject({ turn: { disposition: "open" } });
    expect(send).toHaveBeenCalledTimes(2);
  });

  it("records a valid over-budget probe and sends findings only after UTC midnight", async () => {
    const f = fixture();
    const reply = response(true);
    const send = vi.fn((r: ConverseInput) =>
      Promise.resolve(
        r.purpose === "probe" ? { ...reply, usage: { ...reply.usage, inputTokens: 257 } } : response(false),
      ),
    );
    const open = (at: number) => signedLaneClient({ ...f.ports, now: () => at, client: { converse: send } });
    await expect(open(now).converse(request)).rejects.toMatchObject({ reason: "budget" });
    expect(await f.ports.state.probe()).toMatchObject({ status: "budget" });
    await expect(open(now).converse(request)).rejects.toMatchObject({ reason: "budget" });
    await expect(open(now + nextDay).converse(request)).resolves.toMatchObject({ turn: { disposition: "open" } });
    expect(send.mock.calls.map(([r]) => r.purpose)).toEqual(["probe", undefined]);
  });

  it("requires a closed probe reply before sending findings", async () => {
    const f = fixture();
    const send = vi.fn(async () => ({ ...response(true), turn: { status: "ready", extra: "unexpected" } }));
    await expect(signedLaneClient({ ...f.ports, client: { converse: send } }).converse(request)).rejects.toMatchObject({
      reason: "invalid-schema",
    });
    expect(send).toHaveBeenCalledOnce();
    expect(await f.ports.state.probe()).toMatchObject({ status: "invalid-schema" });
  });

  it("holds ambiguous durable claims without spending another probe", async () => {
    const f = fixture();
    expect(await f.ports.state.claimProbe(now - 15_001)).toBe(true);
    const send = vi.fn();
    await expect(signedLaneClient({ ...f.ports, client: { converse: send } }).converse(request)).rejects.toMatchObject({
      reason: "unknown",
    });
    expect(send).not.toHaveBeenCalled();
  });

  it("allows one scanner to replace a five-minute pending claim and fences its previous owner", async () => {
    const f = fixture();
    const state = f.ports.state;
    const old = now - PROBE_LEASE_MS;
    const caps = f.ports.route.choice.target.caps;
    const previous = { input: 256, output: 64, microusd: 0 };
    expect(await state.reserve("2026-01-01", caps, previous)).toBeNull();
    expect(await state.claimProbe(old)).toBe(true);
    expect(await state.claimProbe(now - 1, old)).toBe(false);
    const send = vi.fn(async (r: ConverseInput) => response(r.purpose === "probe"));
    const open = (runId: string) => signedLaneClient({ ...f.ports, runId, client: { converse: send } });
    const attempts = await Promise.allSettled([open("run-a").probe(), open("run-b").probe()]);
    expect(attempts.filter((a) => a.status === "fulfilled")).toHaveLength(1);
    expect(send).toHaveBeenCalledTimes(1);
    await expect(state.finishProbe(old, "invalid-schema")).rejects.toThrow("claim changed");
    expect(await state.probe()).toEqual({ v: 1, at: now, status: "ready" });
    expect(await f.usage()).toMatchObject({ input: 276, output: 68 });
    expect(f.ports.budget.snapshot()).toMatchObject({ inflight: 0, run: { calls: 1, tokens: 24 } });
    await expect(open("run-c").converse(request)).resolves.toMatchObject({ turnStatus: "ok" });
    expect(send.mock.calls.map(([r]) => r.purpose)).toEqual(["probe", undefined]);
  });

  it("does not send a delayed probe once its claim expires", async () => {
    const f = fixture();
    let clock = now;
    const send = vi.fn(async () => response(true));
    const client = signedLaneClient({
      ...f.ports,
      now: () => clock,
      client: { converse: send },
      record: (event) => {
        clock += PROBE_LEASE_MS;
        return f.ports.record(event);
      },
    });
    await expect(client.probe()).rejects.toMatchObject({ reason: "pending", sent: false });
    expect(send).not.toHaveBeenCalled();
    expect(await f.usage()).toMatchObject({ input: 0, output: 0 });
    expect(f.ports.budget.snapshot().run.calls).toBe(0);
    await signedLaneClient({ ...f.ports, now: () => clock, client: { converse: send } }).probe();
    expect(send).toHaveBeenCalledTimes(1);
    expect(await f.ports.state.probe()).toMatchObject({ at: clock, status: "ready" });
  });

  it("retries transient result writes without resending or replacing terminal probe outcomes", async () => {
    const f = fixture();
    const state = f.ports.state;
    expect(await state.claimProbe(now)).toBe(true);
    const writes = vi.spyOn(f.state.state, "putBytesConditional");
    const failure = new StateError("STATE_WRITE_FAILED", "temporarily unavailable", {
      cause: { $metadata: { httpStatusCode: 503 } },
    });
    writes.mockRejectedValueOnce(failure).mockRejectedValueOnce(failure);
    await state.finishProbe(now, "ready");
    expect(writes).toHaveBeenCalledTimes(3);
    writes.mockRejectedValueOnce(new StateError("STATE_PRECONDITION_FAILED", "conditional write lost"));
    await state.pauseRevision("denied");
    expect(writes).toHaveBeenCalledTimes(5);
    expect(await state.claimProbe(now + PROBE_LEASE_MS, now)).toBe(false);
    expect(await state.probe()).toMatchObject({ at: now, status: "denied" });
  });

  it("bounds failed writes and recovers an unfinished claim on a later scan", async () => {
    const f = fixture();
    await f.ports.state.claimProbe(now);
    const writes = vi.spyOn(f.state.state, "putBytesConditional");
    const failure = new StateError("STATE_WRITE_FAILED", "temporarily unavailable");
    writes.mockRejectedValueOnce(failure).mockRejectedValueOnce(failure).mockRejectedValueOnce(failure);
    await expect(f.ports.state.finishProbe(now, "ready")).rejects.toBe(failure);
    expect(writes).toHaveBeenCalledTimes(3);
    const send = vi.fn(async () => response(true));
    await signedLaneClient({ ...f.ports, now: () => now + PROBE_LEASE_MS, client: { converse: send } }).probe();
    expect(send).toHaveBeenCalledOnce();
    expect(await f.ports.state.probe()).toMatchObject({ status: "ready" });
  });

  it("pauses a changed model ID and an exhausted daily quota before sending any finding", async () => {
    const f = fixture(2048);
    const send = vi.fn(async (r: ConverseInput) => response(r.purpose === "probe"));
    const open = () => signedLaneClient({ ...f.ports, client: { converse: send } });
    await expect(open().converse({ ...request, modelId: "example.changed-v1:0" })).rejects.toMatchObject({
      reason: "route",
    });
    await expect(open().converse(request)).rejects.toMatchObject({ reason: "budget" });
    expect(send.mock.calls.map(([r]) => r.purpose)).toEqual(["probe"]);
  });

  const throttle = () => new AgentCallError("AGENT_THROTTLED", "ThrottlingException", 429, 1);

  it("reads one throttled access check as a wait, and settles the lane ready in the same run", async () => {
    const f = fixture();
    const send = vi.fn((r: ConverseInput) => Promise.resolve(response(r.purpose === "probe")));
    send.mockRejectedValueOnce(throttle());
    const client = signedLaneClient({ ...f.ports, client: { converse: send } });
    await expect(client.converse(request)).resolves.toMatchObject({ turn: { disposition: "open" } });
    expect(f.pause).not.toHaveBeenCalled();
    expect(f.sleep.mock.calls).toEqual([[1500]]);
    expect(await f.ports.state.probe()).toMatchObject({ status: "ready" });
    expect(f.events.map((e) => [e.purpose, e.attempt, e.outcome])).toEqual([
      ["probe", 1, "attempted"],
      ["probe", 1, "throttled"],
      ["probe", 2, "attempted"],
      ["probe", 2, "success"],
      ["investigation", 1, "attempted"],
      ["investigation", 1, "success"],
    ]);
    expect(new Set(f.events.map((e) => e.invocationId)).size).toBe(3);
    // The throttled attempt is not counted: two calls of 20 tokens in and 4 out were answered.
    expect(await f.usage()).toMatchObject({ input: 40, output: 8 });
  });

  it("keeps an access check throttled for a whole run retryable: a later scan checks again and runs", async () => {
    const f = fixture();
    let busy = true;
    const send = vi.fn((r: ConverseInput) =>
      busy ? Promise.reject(throttle()) : Promise.resolve(response(r.purpose === "probe")),
    );
    const open = (at: number) => signedLaneClient({ ...f.ports, now: () => at, client: { converse: send } });
    await expect(open(now).probe()).rejects.toMatchObject({ reason: "transient" });
    expect(send).toHaveBeenCalledTimes(3);
    expect(f.pause).toHaveBeenLastCalledWith("transient");
    expect(await f.ports.state.probe()).toMatchObject({ status: "pending" });
    expect(await f.usage()).toMatchObject({ input: 0, output: 0 });
    busy = false;
    await expect(open(now + PROBE_LEASE_MS).converse(request)).resolves.toMatchObject({
      turn: { disposition: "open" },
    });
    expect(await f.ports.state.probe()).toMatchObject({ status: "ready" });
  });

  it("still ends the check on an unknown outcome that follows a throttle", async () => {
    const f = fixture();
    const send = vi.fn((_: ConverseInput) => Promise.reject<ConverseReply>(new Error("connection ended")));
    send.mockRejectedValueOnce(throttle());
    const open = (at: number) => signedLaneClient({ ...f.ports, now: () => at, client: { converse: send } });
    await expect(open(now).probe()).rejects.toMatchObject({ reason: "unknown" });
    await expect(open(now + PROBE_LEASE_MS).probe()).rejects.toMatchObject({ reason: "unknown" });
    expect(send).toHaveBeenCalledTimes(2);
  });

  it("waits longer between throttled investigation calls, then rests the lane for this run only", async () => {
    const f = fixture();
    let busy = true;
    const send = vi.fn((r: ConverseInput) =>
      r.purpose === "probe" || !busy ? Promise.resolve(response(r.purpose === "probe")) : Promise.reject(throttle()),
    );
    const client = signedLaneClient({ ...f.ports, client: { converse: send } });
    await expect(client.converse(request)).rejects.toMatchObject({ reason: "transient" });
    await expect(client.converse(request)).rejects.toMatchObject({ reason: "transient" });
    expect(send).toHaveBeenCalledTimes(5);
    expect(send.mock.calls.every(([r]) => r.modelId === model)).toBe(true);
    expect(f.sleep.mock.calls).toEqual([[1500], [3000], [6000]]);
    expect(await f.usage()).toMatchObject({ input: 20, output: 4 });
    // The next run, the same day, is not paused.
    busy = false;
    const next = signedLaneClient({ ...f.ports, runId: "next-run", client: { converse: send } });
    await expect(next.converse(request)).resolves.toMatchObject({ turn: { disposition: "open" } });
  });
});

it.each(["eks", "ecs"] as const)(
  "binds installed %s triage to its exact role and private runtime host",
  async (hosting) => {
    const f = fixture();
    const { ctx, stack, seen } = signedModelReadback(f.ports.route, hosting, now);
    const opts = vi.fn((options) => ({
      converse: (req: ConverseInput) => {
        expect(options.host).toBe(signedModelHost);
        expect(options.region).toBe(region);
        expect(options.singleAttempt).toBe(true);
        expect(req.modelId).toBe(model);
        return Promise.resolve(response(req.purpose === "probe"));
      },
    }));
    const opened = await openSignedModelClients(ctx, MODEL_HUB, stack, [f.ports.route], opts);
    expect(opened.ok && [...opened.value.keys()]).toEqual(["triage"]);
    if (!opened.ok) return;
    const transport = opened.value.get("triage");
    if (transport === undefined) throw new Error("missing triage client");
    await signedLaneClient({ ...f.ports, client: transport }).converse(request);
    expect(seen).toEqual([...MODEL_READS]);
    expect(f.events.at(-1)).toMatchObject({ purpose: "investigation", selectedId: model, outcome: "success" });
  },
);

it("checks the entire fixed profile across grants and refuses missing or additional backing models", async () => {
  const base = fixture().ports.route;
  const arn = base.choice.target.directArn;
  const directArn = `arn:aws:bedrock:${region}:${account}:inference-profile/us.example`;
  const west = arn.replace(region, "us-west-2");
  const east = arn.replace(region, "us-east-2");
  const grant = (profileArn: string | null, ...resources: string[]) => ({
    action: "bedrock:InvokeModel" as const,
    resources,
    profileArn,
    requestedRegion: null,
    scope: "exact" as const,
  });
  const target = {
    ...base.choice.target,
    kind: "system-profile" as const,
    directArn,
    invokeId: directArn,
    backingModelArn: arn,
    geography: { kind: "fixed" as const, regions: [region, "us-east-2", "us-west-2"] },
    grants: [
      grant(null, directArn),
      grant(directArn, west, arn),
      grant(directArn, east, arn),
      grant("other", "unrelated"),
    ],
  };
  const route = { ...base, choice: { ...base.choice, target } };
  const { ctx, stack } = signedModelReadback(route, "eks", now);
  let models = [east, west, arn];
  const fake = new Fake(() =>
    jsonAnswer({
      inferenceProfileId: "us.example",
      inferenceProfileArn: directArn,
      inferenceProfileName: "example",
      type: "SYSTEM_DEFINED",
      status: "ACTIVE",
      models: models.map((modelArn) => ({ modelArn })),
    }),
  );
  Object.assign(ctx, { broker: { scope: () => ({}) } });
  Object.assign(ctx.clients, { lite: () => ({ options: () => serviceOptions(fake.transport, { region }) }) });
  const opened = await openSignedModelClients(ctx, MODEL_HUB, stack, [route], () => ({
    converse: async () => response(true),
  }));
  const client = opened.ok && opened.value.get("triage");
  if (!client) throw new Error("missing triage client");
  expect(await client.routeCurrent()).toBe(true);
  for (models of [
    [arn, west],
    [arn, east, east],
    [arn, west, east, arn.replace(region, "eu-west-1")],
  ]) {
    expect(await client.routeCurrent()).toBe(false);
  }
});

it.each(MODEL_READS)("stops on an unread %s without starting Bedrock", async (fault) => {
  const f = fixture();
  const { ctx, stack, seen } = signedModelReadback(f.ports.route, "eks", now, fault);
  const make = vi.fn();
  const result = await openSignedModelClients(ctx, MODEL_HUB, stack, [f.ports.route], make);
  expect(result.ok && result.value.has("triage")).toBe(false);
  expect(make).not.toHaveBeenCalled();
  expect(seen).toEqual(MODEL_READS.slice(0, MODEL_READS.indexOf(fault) + 1));
});

it.each(["stack parameters", "endpoint grant"] as const)("isolates another lane's drift in %s", async (drift) => {
  const triage = fixture().ports.route;
  const hunt = fixture(32_768, stored(), "hunt").ports.route;
  const policy = laneEndpointPolicy(drift === "endpoint grant" ? [triage] : [triage, hunt]);
  if (!policy.ok) throw new Error(policy.notRead);
  const { ctx, stack } = signedModelReadback(triage, "eks", now, undefined, policy.value);
  const parameters = drift === "endpoint grant" ? { ...stack.parameters, ...modelLaneValues(hunt) } : stack.parameters;
  const opened = await openSignedModelClients(ctx, MODEL_HUB, { ...stack, parameters }, [triage, hunt], () => ({
    converse: () => Promise.resolve(response(true)),
  }));
  expect(opened.ok && [...opened.value.keys()]).toEqual(["triage"]);
});

it("pauses every lane for an endpoint grant with an unscoped principal", async () => {
  const triage = fixture().ports.route;
  const expected = laneEndpointPolicy([triage]);
  if (!expected.ok) throw new Error(expected.notRead);
  const doc = JSON.parse(expected.value);
  doc.Statement.push({ Effect: "Allow", Principal: "*", Action: "bedrock:InvokeModel", Resource: "*" });
  const { ctx, stack } = signedModelReadback(triage, "eks", now, undefined, JSON.stringify(doc));
  const make = vi.fn();
  const opened = await openSignedModelClients(ctx, MODEL_HUB, stack, [triage], make);
  expect(opened.ok && opened.value.has("triage")).toBe(false);
  expect(make).not.toHaveBeenCalled();
});

describe("the time a signed lane's call takes", () => {
  it.each([
    ["answered", () => Promise.resolve(response(false)), "success"],
    [
      "refused by Bedrock",
      () => Promise.reject(new AgentCallError("AGENT_DENIED_UNNAMED", "AccessDeniedException", 403, 1)),
      "denied",
    ],
  ] as const)("is measured from send to answer on the terminal record when %s", async (_name, answer, outcome) => {
    const f = fixture();
    let t = now;
    // Settling the lane's budget takes the scanner 3,000 ms after Bedrock answers: none of it is the provider's.
    const base = f.ports.state;
    const state = new Proxy(base, {
      get(target, key, receiver) {
        if (key === "settle")
          return (...args: Parameters<typeof base.settle>) => {
            t += 3_000;
            return target.settle(...args);
          };
        const value = Reflect.get(target, key, receiver);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    const lane = signedLaneClient({
      ...f.ports,
      state,
      now: () => t,
      client: {
        converse: (call: ConverseInput) => {
          if (call.purpose === "probe") return Promise.resolve(response(true));
          t += 1_250;
          return answer();
        },
      },
    });
    await lane.converse(request).catch(() => undefined);
    const work = f.events.filter((e) => e.purpose === "investigation");
    expect(work.map((e) => [e.outcome, e.durationMs])).toEqual([
      ["attempted", undefined],
      [outcome, 1_250],
    ]);
    // The attempt's own time stays the time it was sent; only the terminal record says how long it took.
    expect(new Set(work.map((e) => e.at)).size).toBe(1);
  });
});
