import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { AgentBudget } from "../../src/agent/ceilings.js";
import { canon } from "../../src/authority/kernel/canon.js";
import {
  choiceGeneration,
  type ModelTargetV1,
  modelTargetRevision,
} from "../../src/authority/kernel/policykeys/model-target.js";
import type { Json } from "../../src/authority/kernel/strictjson.js";
import type { ConverseInput, ConverseReply } from "../../src/awslite/svc/bedrock-runtime.js";
import { parseModelPrices } from "../../src/llm/spend.js";
import { DEFAULT_AGENT_CEILINGS, ModelsLock } from "../../src/model/config.js";
import { InstanceId } from "../../src/model/primitives.js";
import { renderSignedModelRoute } from "../../src/model/scanner-route.js";
import { loadPack } from "../../src/proof/catalog.js";
import { Assignment, executorKeys, runExecutor } from "../../src/proof/runner/executor-main.js";
import { latchFence } from "../../src/proof/runner/fence.js";
import { runnerModels } from "../../src/proof/runner/lambda.js";
import { attackerModel, type ConverseSeam } from "../../src/proof/runner/swarm.js";
import { type ModelInvocation, signedLaneClient } from "../../src/run/agents/signed-model-runtime.js";
import { signedLaneState } from "../../src/run/agents/signed-model-state.js";
import { StateError } from "../../src/state/errors.js";
import type { StateStore } from "../../src/state/s3.js";
import {
  attackerSideOf,
  benchmarkModels,
  ERGO,
  LANE_DEFAULTS,
  measureSideBySide,
  type ObservationInput,
  refuterSideOf,
  SIDE_BY_SIDE_LANES,
} from "./model-side-by-side.js";

// Offline, end to end: the proof executor and the signed refuter lane, the product's own writers, run once with each
// lane's default and once with Ergo; their records go through the producer into the measure.

const ROOT = new URL("../../", import.meta.url);
const text = (p: string) => readFileSync(new URL(p, ROOT), "utf8");
const LOCK = ModelsLock.parse(JSON.parse(text("models.lock")));
const MODELS = runnerModels(text("models.lock"), text("data/model-prices.json"));
const BENCH = benchmarkModels(MODELS);
const ACCOUNT = "222222222222";
const START = Date.parse("2026-10-30T12:00:00Z");

/** One proof run whose free chain is driven by `model`: two read calls, `stepMs` apart, then done. */
async function proofRun(run: string, model: string, stepMs: number, models = MODELS) {
  const objects = new Map<string, string>();
  const clock = { t: START };
  let turns = 0;
  const converse: ConverseSeam = {
    converse: () => {
      turns += 1;
      const call = { service: "iam", op: "ListRoles", params: {}, as: "f2" };
      return Promise.resolve({
        turn: turns <= 2 ? { note: "", call } : { note: "", done: true },
        turnStatus: "ok",
        turnId: `tu-${turns}`,
        stopReason: "tool_use",
        usage: { inputTokens: 1000, outputTokens: 100 },
        requestId: `mr-${turns}`,
      });
    },
  };
  await runExecutor({
    assignment: Assignment.parse({
      v: 1,
      run,
      foothold: "F2",
      n: 2,
      account: ACCOUNT,
      region: "eu-west-1",
      scope: { org_id: "o-abcdefghij", org_paths: [], excluded_accounts: [], regions: ["eu-west-1"] },
      window: { start: "2026-10-30T11:00:00Z", end: "2026-10-30T15:00:00Z" },
      accounts: [ACCOUNT],
      chains: ["B-01"],
      model,
      bindings: {},
      records_bucket: "wardensec-proof-records-111111111111",
      ceiling_usd: 50,
      fixed_usd: 1,
    }),
    pack: loadPack().pack,
    models,
    sts: {
      assumeRole: (i) =>
        Promise.resolve({
          credentials: {
            accessKeyId: "WDSTFOOTHOLDEXAMPLE1",
            secretAccessKey: "footholdSecretKeyValue000000000000000000",
            sessionToken: "footholdSessionTokenValue0000000",
            expiration: new Date(clock.t + 3_600_000),
          },
          assumedRoleArn: `arn:aws:sts::${ACCOUNT}:assumed-role/foothold-${run}-2/${i.roleSessionName}`,
          sourceIdentity: i.sourceIdentity,
        }),
    },
    send: () => {
      clock.t += stepMs;
      return Promise.resolve({ ok: true, status: 200, requestId: `rid-${clock.t}`, body: {} });
    },
    converse,
    region: "us-east-1",
    sink: {
      put: (key, body) => {
        objects.set(key, body);
        return Promise.resolve();
      },
    },
    fence: latchFence(),
    now: () => new Date(clock.t),
  });
  return objects;
}

const installId = "test-install";
const hub = "123456789012";

function stored(): Pick<StateStore, "scope" | "getBytesWithEtag" | "putBytesConditional"> {
  const all = new Map<string, { bytes: Uint8Array; etag: string }>();
  let n = 0;
  return {
    scope: InstanceId.parse(installId),
    getBytesWithEtag: (key) => Promise.resolve(all.get(key) ?? null),
    putBytesConditional: (key, bytes, _type, cond) => {
      const prior = all.get(key);
      if ("ifMatch" in cond ? prior?.etag !== cond.ifMatch : prior !== undefined)
        return Promise.reject(new StateError("STATE_PRECONDITION_FAILED", "test precondition"));
      all.set(key, { bytes, etag: String(++n) });
      return Promise.resolve();
    },
  };
}

/** The refuter lane signed to call `invokeId`, run for `calls` investigations that each take `callMs`. */
async function refuterRun(run: string, invokeId: string, callMs: number, calls: number, lane: "refuter" | "lead") {
  const region = "us-east-1";
  const profile = invokeId.includes(".amazon.");
  const directArn = profile
    ? `arn:aws:bedrock:${region}:${hub}:inference-profile/${invokeId}`
    : `arn:aws:bedrock:${region}::foundation-model/${invokeId}`;
  const routed = ERGO.regions.map((r) => `arn:aws:bedrock:${r}::foundation-model/${ERGO.base}`);
  const exact = (resources: string[], profileArn: string | null = null) => ({
    action: "bedrock:InvokeModel" as const,
    resources,
    profileArn,
    requestedRegion: null,
    scope: "exact" as const,
  });
  const backing = `arn:aws:bedrock:${region}::foundation-model/${ERGO.base}`;
  const grants = profile ? [exact([directArn]), exact(routed, directArn)] : [exact([directArn])];
  grants.sort((a, b) => (canon(a as unknown as Json) < canon(b as unknown as Json) ? -1 : 1));
  const content = {
    v: 1,
    before: null,
    ref: { lane, accountId: hub, installId, generation: choiceGeneration(installId, hub, 1) },
    target: {
      kind: profile ? "system-profile" : "foundation",
      // A profile target is called by its ARN, which the signed lane records as the selected id.
      invokeId: profile ? directArn : invokeId,
      directArn,
      sourceRegion: region,
      backingModelArn: profile ? backing : null,
      maker: null,
      geography: { kind: "fixed", regions: profile ? [...ERGO.regions] : [region] },
      grants,
      caps: { maxIn: 2048, maxOut: 128, dayIn: 32_768, dayOut: 1024, price: { mode: "tokens-only" } },
      probe: { mode: "single-billed-attempt", maxIn: 256, maxOut: 64, timeoutMs: 15000 },
      globalConsent: false,
      wideConsentSha256: null,
    },
  } as const;
  const choice = {
    ...content,
    ref: { ...content.ref, revision: modelTargetRevision(content as never) },
  } as ModelTargetV1;
  const rendered = renderSignedModelRoute(choice, { partition: "aws", region, account: hub, installId });
  if (!rendered.ok) throw new Error(rendered.notRead);
  const records: ModelInvocation[] = [];
  let t = START + 60_000;
  const reply = (probe: boolean): ConverseReply => ({
    turn: probe ? { status: "ready" } : { disposition: "open" },
    turnStatus: "ok",
    turnId: "tool",
    stopReason: "tool_use",
    requestId: `req-${t}`,
    usage: { inputTokens: 20, outputTokens: 4, totalTokens: 24, cacheReadInputTokens: 0, cacheWriteInputTokens: 0 },
    latencyMs: callMs,
    attempts: 1,
  });
  const client = signedLaneClient({
    route: rendered.value,
    budget: new AgentBudget({
      lock: LOCK,
      ceilings: DEFAULT_AGENT_CEILINGS,
      prices: parseModelPrices(text("data/model-prices.json")),
      signedModels: { [lane]: rendered.value.choice.target.invokeId },
      ...(profile ? { signedModelBackings: { [lane]: backing } } : {}),
      daySpend: { ok: true, day: new Date(t).toISOString().slice(0, 10), usd: 0, gb: 0, chats: new Map() },
      cases: [],
      runId: run,
      runStartMs: t,
      clock: () => t,
    }),
    state: signedLaneState(stored(), choice.ref),
    now: () => t,
    runId: run,
    pause: () => undefined,
    record: (e) => {
      records.push(e);
      return Promise.resolve();
    },
    client: {
      converse: (call: ConverseInput) => {
        t += callMs;
        return Promise.resolve(reply(call.purpose === "probe"));
      },
    },
  });
  for (let i = 0; i < calls; i++) {
    await client.converse({
      modelId: choice.target.kind === "off" ? invokeId : choice.target.invokeId,
      mode: "tool",
      schema: { type: "object", additionalProperties: false },
      system: [{ kind: "text", text: `Refute case ${i}.` }],
      messages: [{ role: "user", content: [{ kind: "text", text: "Synthetic case in the test account." }] }],
      maxTokens: 32,
    });
    t += 10_000;
  }
  return records;
}

async function produced(): Promise<ObservationInput> {
  const [def, ergo] = [
    await proofRun("r20261030a", "us.anthropic.claude-sonnet-5-5", 4_000),
    await proofRun("r20261030b", ERGO.invoke[0] as string, 2_000, BENCH),
  ];
  return {
    schema: "model-side-by-side-observations/2",
    candidate_commit: "a".repeat(40),
    run: "https://example.com/runs/side-by-side",
    method: "https://example.com/method/side-by-side",
    started_at: "2026-10-30T11:00:00Z",
    ended_at: "2026-10-30T15:00:00Z",
    attacker: [
      attackerSideOf(LANE_DEFAULTS.attacker, "r20261030a", def, {
        usd_micros: 45_000,
        run: "r20261030a",
        ref: "billing/r20261030a",
      }),
      attackerSideOf(ERGO.base, "r20261030b", ergo, {
        usd_micros: 6_000,
        run: "r20261030b",
        ref: "billing/r20261030b",
      }),
    ],
    refuter: [
      refuterSideOf(
        LANE_DEFAULTS.refuter,
        "scan-default",
        await refuterRun("scan-default", LANE_DEFAULTS.refuter, 1_500, 2, "refuter"),
        {
          usd_micros: 1_200,
          run: "scan-default",
          ref: "billing/scan-default",
        },
      ),
      refuterSideOf(
        ERGO.base,
        "scan-ergo",
        await refuterRun("scan-ergo", ERGO.invoke[0] as string, 800, 1, "refuter"),
        null,
      ),
    ],
  };
}

describe("the Ergo side-by-side measurement", () => {
  it("measures Ergo beside each lane's current default", () => {
    expect(ERGO).toEqual({
      base: "amazon.ergo-1.0",
      invoke: ["us.amazon.ergo-1.0", "global.amazon.ergo-1.0"],
      regions: ["us-east-1", "us-west-2"],
    });
    expect(LANE_DEFAULTS).toEqual({ attacker: LOCK.roles.attacker?.allow[0], refuter: LOCK.roles.refuter.allow[0] });
    expect(SIDE_BY_SIDE_LANES).toEqual(["attacker", "refuter"]);
  });

  it("runs Ergo in the swarm benchmark only: the release's attacker class still refuses it", () => {
    expect(() => attackerModel(MODELS.lock, ERGO.invoke[0] as string)).toThrow(/attacker class/);
    expect(attackerModel(BENCH.lock, ERGO.invoke[0] as string).id).toBe(ERGO.invoke[0]);
    expect(() => attackerModel(BENCH.lock, ERGO.base)).toThrow(/attacker class/);
    expect(LOCK.roles.attacker?.allow).not.toContain(ERGO.base);
  });

  it("derives the comparison from the records the executor and the signed lane write, the same bytes every time", async () => {
    const observation = await produced();
    const a = measureSideBySide(observation);
    expect(JSON.stringify(measureSideBySide(structuredClone(observation)))).toBe(JSON.stringify(a));
    if (a.schema !== "model-side-by-side/1") throw new Error(JSON.stringify(a));
    expect(a).toMatchObject({ basis: "measured", not_observed: [], candidate: ERGO.base });
    expect(a.lanes.attacker.map((r) => [r.side, r.run, r.called_as, r.regions])).toEqual([
      ["default", "r20261030a", ["us.anthropic.claude-sonnet-5-5"], ["us-east-1"]],
      ["candidate", "r20261030b", [ERGO.invoke[0]], ["us-east-1"]],
    ]);
    for (const [row, stepMs] of [
      [a.lanes.attacker[0], 4],
      [a.lanes.attacker[1], 2],
    ] as const) {
      expect(row?.seconds).toMatchObject({ kind: "between_call_starts", median: stepMs, max: stepMs });
      expect(row?.steps_attempted).toBeGreaterThan(0);
    }
    expect(a.lanes.refuter).toEqual([
      expect.objectContaining({
        side: "default",
        steps_attempted: 2,
        refused: 0,
        errors: 0,
        seconds: { kind: "call_duration", median: 1.5, max: 1.5, samples: 2 },
        usd: 0.0012,
      }),
      expect.objectContaining({
        side: "candidate",
        called_as: [ERGO.invoke[0]],
        steps_attempted: 1,
        seconds: { kind: "call_duration", median: 0.8, max: 0.8, samples: 1 },
        // No billing line was read for it: not observed, never a zero.
        usd: "not observed",
      }),
    ]);
  });

  it("says a terminal record with no measured duration is not observed, never zero seconds", async () => {
    const o = await produced();
    const legacy = o.refuter[1] as { invocations: { durationMs?: number }[] };
    for (const i of legacy.invocations) delete i.durationMs;
    const r = measureSideBySide(o);
    if (r.schema !== "model-side-by-side/1") throw new Error(JSON.stringify(r));
    expect(r.lanes.refuter[1]).toMatchObject({ steps_attempted: 1, seconds: "not observed" });
  });

  it("leaves outcomes unobserved, and the record incomplete, when an attempt has no recorded outcome", async () => {
    const o = await produced();
    const side = o.refuter[1] as { invocations: { purpose: string; outcome: string }[] };
    side.invocations = side.invocations.filter((i) => i.purpose !== "investigation" || i.outcome === "attempted");
    const r = measureSideBySide(o);
    expect(r).toMatchObject({ basis: "incomplete", not_observed: ["refuter/candidate"] });
    if (r.schema === "model-side-by-side/1")
      expect(r.lanes.refuter[1]).toMatchObject({
        steps_attempted: 1,
        refused: "not observed",
        errors: "not observed",
        seconds: "not observed",
      });
  });

  it.each([
    [
      "the candidate's attacker chains",
      (o: ObservationInput) => {
        o.attacker[1] = attackerSideOf(ERGO.base, "r20261030b", new Map(), null);
      },
      "attacker/candidate",
    ],
    [
      "the candidate's refuter calls",
      (o: ObservationInput) => {
        (o.refuter[1] as { invocations: unknown[] }).invocations = [];
      },
      "refuter/candidate",
    ],
  ] as const)("is incomplete, never measured, without %s", async (_name, drop, side) => {
    const o = await produced();
    drop(o);
    const r = measureSideBySide(o);
    expect(r).toMatchObject({ schema: "model-side-by-side/1", basis: "incomplete", not_observed: [side] });
    const lane = side.split("/")[0] as "attacker" | "refuter";
    if (r.schema === "model-side-by-side/1")
      expect(r.lanes[lane][1]).toMatchObject({
        steps_attempted: "not observed",
        refused: "not observed",
        errors: "not observed",
      });
  });

  const edits: [string, (o: ObservationInput) => unknown, RegExp][] = [
    ["a lane without its candidate", (o) => o.attacker.pop(), /attacker: expected one candidate side, found 0/],
    ["a lane without its default", (o) => o.refuter.shift(), /refuter: expected one default side, found 0/],
    [
      "a model that is neither side",
      (o) => ((o.refuter[0] as { model: string }).model = "amazon.nova-pro-v1:0"),
      /neither the lane's default/,
    ],
    [
      "chain records of another run",
      (o) => ((o.attacker[1] as { run: string }).run = "r20261030a"),
      /not run r20261030a's/,
    ],
    [
      "refuter calls of another run",
      (o) => ((o.refuter[1] as { run: string }).run = "scan-default"),
      /is not run scan-default's/,
    ],
    [
      "refuter calls signed for another lane",
      (o) => {
        for (const i of (o.refuter[1] as { invocations: { choice: { lane: string } }[] }).invocations)
          i.choice = { ...i.choice, lane: "lead" };
      },
      /was signed for the lead lane/,
    ],
    [
      "a cost line of another run, even one whose name contains this run's",
      (o) => {
        const cost = (o.refuter[0] as { cost: { run: string; ref: string } }).cost;
        cost.run = "scan-default-2";
        cost.ref = "billing/scan-default-2";
      },
      /the cost of run scan-default is a billed line of run scan-default-2/,
    ],
    [
      "call-log lines of another run beside this run's chains",
      (o) => {
        const other = o.attacker[1] as { calls: { source_identity: string | null }[] };
        const mine = o.attacker[0] as { calls: unknown[] };
        mine.calls.push(...structuredClone(other.calls));
      },
      /a call-log line offered for anthropic\.claude-sonnet-5-5 is not run r20261030a's/,
    ],
    [
      "the candidate by a route Bedrock does not serve it on",
      (o) => {
        for (const i of (o.refuter[1] as { invocations: { selectedId: string }[] }).invocations)
          i.selectedId = "eu.amazon.ergo-1.0";
      },
      /eu\.amazon\.ergo-1\.0 is not a route/,
    ],
    [
      "an answer with no attempt recorded",
      (o) => {
        const side = o.refuter[0] as { invocations: { outcome: string; purpose: string }[] };
        const first = side.invocations.findIndex((i) => i.purpose === "investigation" && i.outcome === "attempted");
        side.invocations.splice(first, 1);
      },
      /ended with no attempt recorded/,
    ],
    ["an observation outside the run window", (o) => (o.ended_at = "2026-10-30T12:00:01Z"), /outside the run window/],
  ];
  it.each(edits)("refuses %s", async (_name, edit, problem) => {
    const o = await produced();
    edit(o);
    const r = measureSideBySide(o);
    expect(r).toMatchObject({ schema: "model-side-by-side-rejection/1", status: "invalid" });
    expect(JSON.stringify(r)).toMatch(problem);
  });

  it("refuses a document that is not an observation", () => {
    expect(measureSideBySide(null)).toMatchObject({ status: "invalid" });
  });

  it("writes call-log keys the producer reads", () => {
    expect(executorKeys.calls("r20261030a", "F2")).toBe("proof/r20261030a/calls/F2.jsonl");
    expect(executorKeys.chains("r20261030a", "F2")).toBe("proof/r20261030a/calls/F2.chains.json");
  });
});
