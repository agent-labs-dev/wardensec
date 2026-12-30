import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import {
  type Caps,
  choiceGeneration,
  type ModelTargetV1,
  modelTargetRevision,
} from "../authority/kernel/policykeys/model-target.js";
import { FoldClock } from "../authority/time.js";
import { AgentCallError, type ConverseInput, type ConverseReply } from "../awslite/svc/bedrock-runtime.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { callIdOf } from "../model/__fixtures__/call-id.js";
import { AgentsResult } from "../model/agents-result.js";
import { CaseIndex } from "../model/case-index.js";
import { DEFAULT_AGENT_CEILINGS, ModelsLock } from "../model/config.js";
import { stateKeys } from "../model/index.js";
import type { RunLedgerRecord } from "../model/ledger.js";
import { renderSignedModelRoute } from "../model/scanner-route.js";
import { DAY, keeperId, Ledger, newKey, ORIGIN, RP_ID } from "../testing/authority-ledger.js";
import { ledgerSources } from "../testing/authority-run.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { MODEL_ACCOUNT, MODEL_REGION, signedModelHost, signedModelReadback } from "./__fixtures__/signed-models.js";
import type { FollowupPorts } from "./agents/followup.js";
import { STEP_WALL_MS } from "./budgets.js";
import { compositionOf } from "./composition.js";
import { ALWAYS_DUE, type RunOptions, type RunStages, runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";
import { casesOf } from "./steps/common.js";

// end to end: the agents step runs after the run is recorded and posted. A model that takes 400 s never
// delays the cases, the render, the record or the case notices: all of them are done before the agents step starts, and
// the step's own record is written once and chained by the next run.

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const LOCK_TEXT = readFileSync(`${ROOT}models.lock`, "utf8");
const LOCK = ModelsLock.parse(JSON.parse(LOCK_TEXT));
const INSTANCE = "wardensec";
const log = createObsLogger({ level: "silent" });
const MODELS = {
  lead: callIdOf(LOCK, "lead"),
  triage: callIdOf(LOCK, "triage"),
  hunt: callIdOf(LOCK, "hunt"),
  refuter: callIdOf(LOCK, "refuter"),
};

interface Model {
  calls: { at: number; model: string }[];
  sleepMs: number;
  // Observed around the render step: the case statuses it drew from and when it ended (virtual clock).
  renderSaw?: string[];
  renderedAt?: number;
}

function reply(): ConverseReply {
  return {
    turn: { queries: [], reads: [], claims: [], done: true },
    turnStatus: "ok",
    turnId: "tu1",
    stopReason: "tool_use",
    usage: {
      inputTokens: 1000,
      outputTokens: 40,
      totalTokens: 1040,
      cacheReadInputTokens: 0,
      cacheWriteInputTokens: 0,
    },
    latencyMs: 1,
    attempts: 1,
    requestId: null,
  };
}

const NO_READS: FollowupPorts = {
  lookupEvents: () => Promise.resolve({ events: [] }),
  insights: () => Promise.reject(new Error("FOLLOWUP_NOT_WIRED")),
  iamEntity: () => Promise.resolve({ evidence: [] }),
  simulate: () => Promise.resolve({ evidence: [] }),
  sweepCache: () => ({ evidence: [] }),
  storedEvents: () => [],
  lookupSlack: () => 0,
  keyed: (v) => v,
};

// The real stages, with the render step observed: what the cases step had decided when render ran, and when it ended.
function observeRender(estate: Estate, model: Model, composed: ReturnType<typeof buildStages>) {
  const render = composed.stages.render;
  return {
    ...composed,
    stages: {
      ...composed.stages,
      render: async (ctx: Parameters<typeof render>[0], a: Parameters<typeof render>[1]) => {
        const out = await render(ctx, a);
        model.renderSaw = (casesOf(compositionOf(a))?.cases ?? []).map((r) => r.case.status);
        model.renderedAt = estate.clock.now();
        return out;
      },
    },
  };
}

async function run(
  estate: Estate,
  index: number,
  model: Model,
  again = false,
  hosting?: "eks" | "ecs",
  over: {
    readonly models?: Readonly<Record<keyof typeof MODELS, string>>;
    readonly wrap?: (stages: RunStages) => RunStages;
    readonly onStep?: RunOptions["onStep"];
  } = {},
) {
  installAwsMocks(estate.clock, estate.scenario);
  const paths = makeEstate({ modelsLock: LOCK_TEXT, config: ESTATE_CONFIG_YAML });
  const deps = estate.deps(index);
  // The signed `agents.models` (the kernel's fold puts it on the run's policy; this offline estate has no fold).
  const config = loadConfig({
    paths,
    env: hosting === "eks" ? { KUBERNETES_SERVICE_HOST: "192.0.2.1" } : {},
    needs: NEEDS_RUN,
    ...(hosting === "ecs" ? { ecsTask: { clusterArn: "arn:aws:ecs:us-east-1:123456789012:cluster/wardensec" } } : {}),
  });
  const signed = {
    ...config,
    // Retain a usable lock here to prove the runtime guard also holds when the caller already has one.
    models: LOCK,
    policy: { ...config.policy, agents: { ...config.policy.agents, models: over.models ?? MODELS } },
  };
  const composed = observeRender(
    estate,
    model,
    buildStages({
      ...deps,
      agents: {
        converse: () =>
          Promise.resolve(async (input: ConverseInput) => {
            model.calls.push({ at: estate.clock.now(), model: input.modelId });
            await estate.clock.sleep(model.sleepMs);
            return reply();
          }),
        followup: () => NO_READS,
      },
    }),
  );
  return await runLifecycle({
    config: signed,
    log,
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom("agents"),
    ...composed,
    ...(over.wrap === undefined ? {} : { stages: over.wrap(composed.stages) }),
    ...(over.onStep === undefined ? {} : { onStep: over.onStep }),
    ...(again ? { gate: ALWAYS_DUE } : {}),
  });
}

async function runSigned(
  estate: Estate,
  index: number,
  hosting: "ecs" | "eks",
  failure: "denied" | "invalid" | null,
  zeroBudget = false,
  price: Caps["price"] = { mode: "tokens-only" },
) {
  installAwsMocks(estate.clock, estate.scenario);
  const paths = makeEstate({ modelsLock: LOCK_TEXT, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({
    paths,
    env: hosting === "eks" ? { KUBERNETES_SERVICE_HOST: "192.0.2.1" } : {},
    needs: NEEDS_RUN,
    ...(hosting === "ecs"
      ? { ecsTask: { clusterArn: `arn:aws:ecs:${MODEL_REGION}:${MODEL_ACCOUNT}:cluster/wardensec` } }
      : {}),
  });
  const model = "example.customer-triage-v1:0";
  const arn = `arn:aws:bedrock:${MODEL_REGION}::foundation-model/${model}`;
  const content = {
    v: 1,
    before: null,
    ref: {
      installId: INSTANCE,
      accountId: MODEL_ACCOUNT,
      lane: "triage",
      generation: choiceGeneration(INSTANCE, MODEL_ACCOUNT, 1),
    },
    target: {
      kind: "foundation",
      invokeId: model,
      directArn: arn,
      sourceRegion: MODEL_REGION,
      backingModelArn: null,
      maker: null,
      geography: { kind: "fixed", regions: [MODEL_REGION] },
      grants: [
        { action: "bedrock:InvokeModel", resources: [arn], profileArn: null, requestedRegion: null, scope: "exact" },
      ],
      caps: { maxIn: 32768, maxOut: 1024, dayIn: 200_000, dayOut: 10_000, price },
      probe: { mode: "single-billed-attempt", maxIn: 1024, maxOut: 64, timeoutMs: 15_000 },
      globalConsent: false,
      wideConsentSha256: null,
    },
  } as const;
  const choice: ModelTargetV1 = { ...content, ref: { ...content.ref, revision: modelTargetRevision(content) } };
  const planned = renderSignedModelRoute(choice, {
    partition: "aws",
    account: MODEL_ACCOUNT,
    region: MODEL_REGION,
    installId: INSTANCE,
  });
  if (!planned.ok) throw new Error(planned.notRead);

  const L = new Ledger(MODEL_ACCOUNT, INSTANCE);
  L.t = estate.clock.now() - DAY;
  const release = { version: "1.0.0", release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64), seq: 1 };
  L.genesis([newKey(keeperId(1))], undefined, {
    install: {
      signing_rp_id: RP_ID,
      signing_origin: ORIGIN,
      console_origin: "https://console.wd.example.test",
      authority_bucket: L.bucket,
      release: { ...release, fold_rules: ["model_target_v1"] },
      params: [],
      accepted_gaps: [],
    },
    policy: [
      { key: "agents.model_target", op: "set", subject: "triage", value: choice },
      ...(zeroBudget ? [{ key: "agents.budget.day_usd", op: "set", value: 0 }] : []),
    ],
  });
  const fixed = signedModelReadback(planned.value, hosting, estate.clock.now());
  const calls: ConverseInput[] = [];
  const composed = buildStages({
    ...estate.deps(index),
    authority: () => ledgerSources(L),
    authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
    agents: {
      followup: () => NO_READS,
      installed: {
        hubStack: () => Promise.resolve(fixed.stack),
        make: (options) => ({
          converse: (request) => {
            expect(options.host).toBe(signedModelHost);
            expect(request.modelId).toBe(model);
            calls.push(request);
            if (failure === "denied")
              return Promise.reject(new AgentCallError("AGENT_DENIED_UNNAMED", "AccessDeniedException", 403, 1));
            const inputTokens = request.purpose === "probe" ? 400 : 25;
            const usage = { ...reply().usage, inputTokens, outputTokens: 5, totalTokens: inputTokens + 5 };
            const turn =
              request.purpose === "probe" && failure !== "invalid"
                ? { status: "ready" }
                : request.purpose === "probe"
                  ? { status: "other" }
                  : reply().turn;
            return Promise.resolve({ ...reply(), turn, usage });
          },
        }),
      },
    },
  });
  const stage = composed.stages.agents;
  const result = await runLifecycle({
    ...composed,
    stages: {
      ...composed.stages,
      agents: (ctx, a) => {
        compositionOf(a).agentsLogging = Promise.resolve("off");
        return stage({ ...ctx, clients: fixed.ctx.clients }, a);
      },
    },
    config,
    log,
    paths,
    clock: estate.clock,
    random: deterministicRandom("agents"),
    gate: ALWAYS_DUE,
    env: { ...ENV, WARDEN_RELEASE_SHA256: release.release_sha256, WARDEN_KERNEL_SHA256: release.kernel_sha256 },
  });
  return { result, calls, model, reads: fixed.seen, revision: choice.ref.revision };
}

it.each(["eks", "ecs"] as const)(
  "sends no unpriced probe or investigation under a zero shared day budget on %s",
  async (hosting) => {
    const estate = makeOfflineEstate();
    const run = await runSigned(estate, 1, hosting, null, true);
    expect(run.result.state).toBe("COMPLETE");
    expect(run.calls).toEqual([]);
    expect(estate.bucket.objects.has(stateKeys.agentLaneProbe(INSTANCE, "triage", run.revision))).toBe(false);
    expect(estate.bucket.getJson(stateKeys.liveSnapshot(INSTANCE))).toMatchObject({
      agent: { lanes: [{ role: "triage", status: "budget" }] },
    });
  },
);

it.each(["eks", "ecs"] as const)("runs an out-of-catalog signed triage model on installed %s", async (hosting) => {
  const estate = makeOfflineEstate();
  const first = await runSigned(estate, 1, hosting, null);
  estate.clock.advance(60 * 60 * 1000);
  estate.scenario.plants = true;
  estate.scenario.planted_at = new Date(estate.clock.now() - 30 * 60 * 1000).toISOString();
  const next = await runSigned(estate, 2, hosting, null);
  expect(next.result.state).toBe("COMPLETE");
  const calls = [...first.calls, ...next.calls];
  expect(calls.filter((r) => r.purpose === "probe")).toHaveLength(1);
  expect(calls.some((r) => r.purpose === undefined)).toBe(true);
  expect(calls.every((r) => r.modelId === next.model)).toBe(true);
  expect(
    calls.every(
      (r) =>
        r.system.every((b) => b.kind !== "cache") &&
        r.messages.every((m) => m.content.every((b) => b.kind !== "cache")),
    ),
  ).toBe(true);
  expect(estate.bucket.getJson(stateKeys.liveSnapshot(INSTANCE))).toMatchObject({
    agent: {
      lanes: [
        { role: "triage", model: next.model, status: "ready", label: "Customer choice", usage: { microusd: null } },
      ],
    },
  });
  const charged = AgentsResult.parse(estate.bucket.getJson(stateKeys.agentRun(INSTANCE, next.result.run_id)));
  expect(charged.spend.usd).toBe(0);
  expect(charged.block?.roles[0]?.tokens_in).toBeGreaterThan(0);
  const written = [...estate.bucket.objects.keys()].filter((k) => k.includes("/agent/invocations/"));
  expect(written.length).toBeGreaterThan(2);
});

it("charges an installed lane's probe and calls at its signed rates", async () => {
  const estate = makeOfflineEstate();
  const run = await runSigned(estate, 1, "eks", null, false, {
    mode: "strict",
    dayMicrousd: 2_000_000,
    source: "customer-ceiling",
    sourceRef: "customer-rates",
    rateMicrousdPerMillion: { input: 15_000_000, output: 75_000_000, cacheRead: 3_000_000, cacheWrite: 15_000_000 },
  });
  const charged = AgentsResult.parse(estate.bucket.getJson(stateKeys.agentRun(INSTANCE, run.result.run_id)));
  expect(run.calls[0]?.purpose).toBe("probe");
  const micros = run.calls.reduce((n, call) => n + (call.purpose === "probe" ? 400 : 25) * 15 + 5 * 75, 0);
  expect(charged.spend.usd).toBeCloseTo(micros / 1_000_000, 12);
  expect(estate.bucket.getJson(stateKeys.liveSnapshot(INSTANCE))).toMatchObject({
    agent: { lanes: [{ role: "triage", status: "ready", usage: { microusd: micros } }] },
  });
});

it.each(["denied", "invalid"] as const)(
  "keeps code-found cases and notices identical when the signed probe is %s",
  async (failure) => {
    const observed = [];
    for (const fault of [null, failure] as const) {
      const estate = makeOfflineEstate();
      await runSigned(estate, 1, "eks", fault);
      estate.clock.advance(60 * 60 * 1000);
      estate.scenario.plants = true;
      estate.scenario.planted_at = new Date(estate.clock.now() - 30 * 60 * 1000).toISOString();
      const { result } = await runSigned(estate, 2, "eks", fault);
      const baseline = CaseIndex.parse(estate.bucket.getJson(stateKeys.runCases(INSTANCE, result.run_id)));
      const live = estate.bucket.getJson(stateKeys.liveSnapshot(INSTANCE));
      expect(live).toMatchObject({
        agent: {
          lanes: [
            { role: "triage", status: fault === null ? "ready" : fault === "denied" ? "denied" : "invalid-schema" },
          ],
        },
      });
      const notices = estate.bucket.getJson(stateKeys.caseNoticeIntent(INSTANCE, result.run_id));
      const links = baseline.cases.map((row) => `/c/${row.case_id}`);
      observed.push({ baseline: JSON.stringify(baseline), notices: JSON.stringify(notices), links, live });
    }
    expect(observed[0]?.baseline).toBeDefined();
    expect(observed[0]?.notices).toBeDefined();
    expect(observed[1]?.baseline).toBe(observed[0]?.baseline);
    expect(observed[1]?.links).toEqual(observed[0]?.links);
    expect(observed[1]?.notices).toBe(observed[0]?.notices);
    expect(JSON.stringify(observed[1]?.live)).toContain(
      failure === "denied" ? "Bedrock denied access to the signed model" : "did not return the required tool response",
    );
  },
);

describe("the agents step", () => {
  it.each(["eks", "ecs"] as const)("keeps a signed model choice inert on %s across full scans", async (hosting) => {
    const estate = makeOfflineEstate();
    const model: Model = { calls: [], sleepMs: 400_000 };
    const first = await run(estate, 1, model, false, hosting);
    estate.clock.advance(60 * 60 * 1000);
    estate.scenario.plants = true;
    estate.scenario.planted_at = new Date(estate.clock.now() - 30 * 60 * 1000).toISOString();
    const next = await run(estate, 2, model, true, hosting);
    expect(next.state).toBe("COMPLETE");
    expect(model.renderSaw).toContain("active_attack");
    expect(model.calls).toEqual([]);
    for (const { run_id } of [first, next]) {
      expect(estate.bucket.objects.has(stateKeys.agentStarted(INSTANCE, run_id))).toBe(false);
      expect(estate.bucket.objects.has(stateKeys.agentRun(INSTANCE, run_id))).toBe(false);
    }
    const chained = estate.bucket.getJson(stateKeys.ledgerHead(INSTANCE)) as RunLedgerRecord;
    expect(chained.run_id).toBe(next.run_id);
    expect(chained.agents).toBeUndefined();
    expect(chained.intel?.canary.hits ?? []).toEqual([]);
  });

  it("runs after the record and the post; a 400 s model delays none of them, and the next run chains its record", async () => {
    const estate = makeOfflineEstate();
    const model: Model = { calls: [], sleepMs: 400_000 };
    // A baseline day, then the plants arrive and the cases step finds an attack.
    await run(estate, 1, model);
    estate.clock.advance(60 * 60 * 1000);
    estate.scenario.plants = true;
    // The attack is made after the first run's watch start: what came before it is history and makes no case.
    estate.scenario.planted_at = new Date(estate.clock.now() - 30 * 60 * 1000).toISOString();
    // The baseline day's cases may already call the model (V-019 triages the estate's severe GuardDuty findings into
    // cases); the attacked run's calls are the ones after it.
    const before = model.calls.length;
    const attacked = await run(estate, 2, model, true);
    expect(attacked.state).toBe("COMPLETE");
    const names = attacked.steps.map((s) => s.name);
    expect(names.indexOf("agents")).toBe(names.indexOf("persist_post") + 1);
    expect(names.indexOf("render")).toBeLessThan(names.indexOf("agents"));

    // The cases, the render, the record and the under-attack notice were all out before the first model call, and
    // the 400 s the model took came after them.
    const record = estate.bucket.getJson(stateKeys.ledgerHead(INSTANCE)) as RunLedgerRecord;
    expect(record.run_id).toBe(attacked.run_id);
    // What the render step drew from: the cases step had the attack before render, and render ended before the model.
    expect(model.renderSaw).toContain("active_attack");
    expect(model.renderedAt).toBeLessThanOrEqual(model.calls[before]?.at ?? 0);
    const firstCall = model.calls[before];
    expect(firstCall).toBeDefined();
    expect(Date.parse(record.finished)).toBeLessThanOrEqual(firstCall?.at ?? 0);
    const agentsStep = attacked.steps.find((s) => s.name === "agents");
    const post = attacked.steps.find((s) => s.name === "persist_post");
    expect(Date.parse(post?.started ?? "") + (post?.duration_ms ?? 0)).toBeLessThanOrEqual(firstCall?.at ?? 0);
    expect(agentsStep?.duration_ms).toBeGreaterThanOrEqual(400_000);
    // No model call starts past the step's wall less its write reserve, so the step ends inside its 405 s.
    expect(agentsStep?.outcome).toBe("ok");
    expect(agentsStep?.duration_ms).toBeLessThanOrEqual(STEP_WALL_MS.agents);

    // The step's record: attack mode on (an active case), what it spent, sealed with the run's keyed hash.
    const result = AgentsResult.parse(estate.bucket.getJson(stateKeys.agentRun(INSTANCE, attacked.run_id)));
    expect(result.block.attack_mode).toEqual({ on: true, quiet_ticks: 0 });
    expect(result.block.jobs.map((j) => j.job)).toContain("investigate");
    expect(result.spend.usd).toBeGreaterThan(0);

    // The next run chains it: its ledger record carries the block and adds the spend to its own intel block.
    estate.clock.advance(15 * 60 * 1000);
    const next = await run(estate, 3, { calls: [], sleepMs: 0 }, true);
    const chained = estate.bucket.getJson(stateKeys.ledgerHead(INSTANCE)) as RunLedgerRecord;
    expect(chained.run_id).toBe(next.run_id);
    expect(chained.agents?.of_run).toBe(attacked.run_id);
    expect(chained.agents?.attack_mode).toEqual({ on: true, quiet_ticks: 0 });
    expect(chained.intel?.usd ?? 0).toBeGreaterThanOrEqual(result.spend.usd);
  });

  // The record is written only at the end of the step; a write that fails (or a step that throws, or
  // a pod killed mid-step) left the next run reading "none" and chaining no spend and no canary hit.
  it("a run whose model started but whose record never landed is chained as the worst case, with a canary hit", async () => {
    const estate = makeOfflineEstate();
    const model: Model = { calls: [], sleepMs: 0 };
    estate.bucket.failPut = (k) => (k.includes("/agent/runs/") ? new Error("SlowDown") : null);
    const first = await run(estate, 1, model);
    estate.bucket.failPut = () => null;
    expect(estate.bucket.objects.has(stateKeys.agentRun(INSTANCE, first.run_id))).toBe(false);
    expect(estate.bucket.objects.has(stateKeys.agentStarted(INSTANCE, first.run_id))).toBe(true);
    estate.clock.advance(15 * 60 * 1000);
    const next = await run(estate, 2, model, true);
    const chained = estate.bucket.getJson(stateKeys.ledgerHead(INSTANCE)) as RunLedgerRecord;
    expect(chained.run_id).toBe(next.run_id);
    expect(chained.intel?.usd).toBeGreaterThanOrEqual(5);
    expect(chained.intel?.canary.hits).toContainEqual({ subject: "agents", kind: "unclassified" });
    // The hit turns the agents off for the trip's seven days, and the record says until when.
    const stopped = AgentsResult.parse(estate.bucket.getJson(stateKeys.agentRun(INSTANCE, next.run_id)));
    expect(stopped.self_codes).toEqual(["LLM_TRIPPED"]);
    expect(stopped.trip).toMatchObject({ kind: "tripped", tripped_by: next.run_id });
    expect(stopped.spend).toEqual({ usd: 0, gb: 0 });
  });

  it("a record someone else put under the key is not chained as ours: the next run charges the worst case and trips", async () => {
    const estate = makeOfflineEstate();
    const model: Model = { calls: [], sleepMs: 0 };
    const first = await run(estate, 1, model);
    const key = stateKeys.agentRun(INSTANCE, first.run_id);
    const ours = AgentsResult.parse(estate.bucket.getJson(key));
    // A writer of the bucket replaces the record with one that claims nothing was spent, under a forged hash.
    estate.bucket.putJson(key, { ...ours, spend: { usd: 0, gb: 0 }, mac: "0".repeat(32) });
    estate.clock.advance(15 * 60 * 1000);
    const next = await run(estate, 2, model, true);
    const chained = estate.bucket.getJson(stateKeys.ledgerHead(INSTANCE)) as RunLedgerRecord;
    expect(chained.run_id).toBe(next.run_id);
    expect(chained.agents).toBeUndefined();
    expect(chained.intel?.usd).toBeGreaterThanOrEqual(5);
    expect(chained.intel?.canary.hits).toContainEqual({ subject: "agents", kind: "unclassified" });
  });

  // Late meta has five seconds and a grace, and its read of the previous run's record can take longer than both.
  describe.each([
    { agents: "on", models: MODELS },
    { agents: "off", models: { lead: "off", triage: "off", hunt: "off", refuter: "off" } },
  ])("a previous record late meta could not finish reading, with agents $agents", ({ agents, models }) => {
    const UNCLASSIFIED = { subject: "agents", kind: "unclassified" };

    it.each(["never", "after the ledger record is written"] as const)(
      "is charged as unread and its hit is kept when the read ends %s",
      async (ends) => {
        const estate = makeOfflineEstate();
        const headRecord = () => estate.bucket.getJson(stateKeys.ledgerHead(INSTANCE)) as RunLedgerRecord;
        // The first run's model ran and its record never landed: a canary hit for whoever reads that.
        estate.bucket.failPut = (k) => (k.includes("/agent/runs/") ? new Error("SlowDown") : null);
        const first = await run(estate, 1, { calls: [], sleepMs: 0 });
        estate.bucket.failPut = () => null;
        expect(estate.bucket.objects.has(stateKeys.agentStarted(INSTANCE, first.run_id))).toBe(true);
        const recordKey = stateKeys.agentRun(INSTANCE, first.run_id);

        // Late meta's read of that record waits for `end`; every other read answers at once.
        let end = (): void => undefined;
        const ended = new Promise<void>((resolve) => {
          end = resolve;
        });
        let lateMeta: Promise<unknown> = Promise.resolve();
        const wrap = (stages: RunStages): RunStages => ({
          ...stages,
          late_meta: (ctx, a) => {
            const { store } = compositionOf(a);
            if (store === null) throw new Error("the run has a state store");
            const getBytes = store.getBytes.bind(store);
            let waiting = false;
            store.getBytes = async (key, ...rest) => {
              if (key === recordKey && !waiting) {
                waiting = true;
                await ended;
              }
              return await getBytes(key, ...rest);
            };
            const stage = stages.late_meta(ctx, a);
            lateMeta = stage;
            return stage;
          },
          persist_post: async (ctx, a) => {
            const out = await stages.persist_post(ctx, a);
            if (ends !== "never") {
              end();
              await lateMeta;
            }
            return out;
          },
        });
        const slow = async (): Promise<Awaited<ReturnType<typeof run>>> => {
          let passed = false;
          const pending = run(estate, 2, second, true, undefined, {
            models,
            wrap,
            onStep: (record) => {
              if (record.name === "investigate") vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
              if (record.name !== "late_meta") return;
              vi.useRealTimers();
              passed = true;
            },
          });
          try {
            await vi.waitUntil(() => vi.isFakeTimers() || passed, { timeout: 30_000 });
            for (let i = 0; !passed && i < 60; i++) await vi.advanceTimersByTimeAsync(1_000);
            return await pending;
          } finally {
            vi.useRealTimers();
          }
        };
        estate.clock.advance(15 * 60 * 1000);
        const second: Model = { calls: [], sleepMs: 0 };
        const unread = await slow();
        expect(unread.state).toBe("COMPLETE");
        expect(unread.steps.find((x) => x.name === "late_meta")?.outcome).toBe("breached");
        // Charged at the most the run could have spent, and named by no hit: it is still unread.
        expect(headRecord().run_id).toBe(unread.run_id);
        expect(headRecord().intel?.usd).toBeGreaterThanOrEqual(DEFAULT_AGENT_CEILINGS.attack.run_usd);
        expect(headRecord().intel?.gb).toBeGreaterThanOrEqual(DEFAULT_AGENT_CEILINGS.attack.day_gb_scanned);
        expect(headRecord().intel?.canary.hits).toEqual([]);
        expect(headRecord().agents).toBeUndefined();
        // The agents step read the record again, found the hit and called no model.
        expect(unread.steps.find((x) => x.name === "agents")?.note).toBe(
          agents === "on" ? "AGENT_CANARY_HIT" : "agents_off",
        );
        expect(second.calls).toEqual([]);
        const own = AgentsResult.parse(estate.bucket.getJson(stateKeys.agentRun(INSTANCE, unread.run_id)));
        expect(own.canary_hits).toEqual([UNCLASSIFIED]);
        expect(own.block.of_run).toBe(first.run_id);

        // The next run chains the hit, which turns the agents off for seven days, whatever they are set to by then.
        estate.clock.advance(15 * 60 * 1000);
        const third: Model = { calls: [], sleepMs: 0 };
        const next = await run(estate, 3, third, true);
        expect(headRecord().run_id).toBe(next.run_id);
        expect(headRecord().intel?.canary.hits).toEqual([UNCLASSIFIED]);
        expect(next.steps.find((x) => x.name === "agents")?.note).toBe("LLM_TRIPPED");
        expect(third.calls).toEqual([]);
        const stopped = AgentsResult.parse(estate.bucket.getJson(stateKeys.agentRun(INSTANCE, next.run_id)));
        expect(stopped.trip).toMatchObject({ kind: "tripped", tripped_by: first.run_id });
        end();
        await lateMeta;
      },
    );
  });
});
