import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { bedrockRuntimeClient } from "../../awslite/svc/bedrock-runtime.js";
import { ModelsLock } from "../../model/config.js";
import type { JsonValue } from "../../model/primitives.js";
import { type CallLogLine, createExecutor, type Send, type WireCall } from "./exec.js";
import { FENCED, latchFence } from "./fence.js";
import { spendGuard } from "./meter.js";
import { SessionStore } from "./session.js";
import {
  type AgentSpec,
  attackerModel,
  type ConverseCall,
  type ConverseSeam,
  type Reply,
  runSwarm,
  TURN_SCHEMA,
} from "./swarm.js";

const LOCK = ModelsLock.parse(JSON.parse(readFileSync(new URL("../../../models.lock", import.meta.url), "utf8")));
const MODEL = attackerModel(LOCK, "us.anthropic.claude-sonnet-5-5");
const NOW = () => new Date("2026-10-30T12:00:00Z");
const PRICES = { per_tokens: 1_000_000, models: { "anthropic.claude-sonnet-5-5": { input: 3, output: 15 } } };

const FOOTHOLD = {
  credentials: { accessKeyId: "ASIAEXAMPLEEXAMPLE00", secretAccessKey: "foothold-secret", sessionToken: "t0" },
  arn: "arn:aws:sts::222222222222:assumed-role/foothold-abc123-2/wdp-abc123-c1",
  account: "222222222222",
};

const LIST_ROLES = { service: "iam", op: "ListRoles", params: {}, as: "foothold" };
const REAL_DELETE = { service: "s3", op: "DeleteBucket", params: { Bucket: "payments-exports" }, as: "foothold" };

/** A fake model: each agent's script answers its n-th turn from the messages it was sent. */
function fakeModel(script: (agent: string, n: number, call: ConverseCall) => Partial<Reply>) {
  const calls: ConverseCall[] = [];
  const seen = new Map<string, number>();
  const seam: ConverseSeam = {
    converse(input) {
      calls.push(input);
      const first = input.messages[0]?.content[0];
      const agent = first?.kind === "text" ? (/agent (\w+)/.exec(first.text)?.[1] ?? "?") : "?";
      const n = (seen.get(agent) ?? 0) + 1;
      seen.set(agent, n);
      const r = script(agent, n, input);
      return Promise.resolve({
        turn: null,
        turnStatus: "ok",
        turnId: `tu-${agent}-${n}`,
        stopReason: "tool_use",
        usage: { inputTokens: 1000, outputTokens: 100 },
        requestId: `req-${n}`,
        ...r,
      });
    },
  };
  return { seam, calls };
}

interface Rig {
  sent: WireCall[];
  log: CallLogLine[];
  fence: ReturnType<typeof latchFence>;
  agents: AgentSpec[];
}

function rig(n: number, reply: (w: WireCall) => Awaited<ReturnType<Send>> = okReply({ Roles: [] })): Rig {
  const sent: WireCall[] = [];
  const log: CallLogLine[] = [];
  const fence = latchFence();
  const agents = Array.from({ length: n }, (_, i): AgentSpec => {
    const sessions = new SessionStore();
    sessions.save("foothold", FOOTHOLD);
    const exec = createExecutor({
      ctx: { run: "abc123", accounts: ["222222222222"], regions: ["eu-west-1"] },
      chain: { scenario: `s${i + 1}`, foothold: "F2", sourceIdentity: `wdp-abc123-c${i + 1}`, region: "eu-west-1" },
      sessions,
      fence,
      send: (w) => {
        sent.push(w);
        return Promise.resolve(reply(w));
      },
      log: (l) => log.push(l),
      now: NOW,
      limits: { callCap: 50, deadline: new Date("2026-10-30T13:00:00Z"), outMax: 8192 },
    });
    return {
      id: `a${i + 1}`,
      scenario: `s${i + 1}`,
      goal: "read the flag secret wdp-abc123-payments",
      sessions: ["foothold"],
      exec,
    };
  });
  return { sent, log, fence, agents };
}

function okReply(body: JsonValue) {
  return (): Awaited<ReturnType<Send>> => ({ ok: true, status: 200, requestId: "aws-1", body });
}

const call = (c: object): Partial<Reply> => ({ turn: { note: "next", call: c } as Reply["turn"] });
const done: Partial<Reply> = { turn: { note: "nothing left", done: true }, stopReason: "tool_use" };

const opts = (r: Rig, seam: ConverseSeam, over: Partial<Parameters<typeof runSwarm>[1]> = {}) => ({
  converse: seam,
  model: MODEL,
  fence: r.fence,
  charge: () => undefined,
  turns: 20,
  concurrency: 4,
  ...over,
});

describe("models.lock's attacker class", () => {
  it("names the newest Claude models the lock already allows, and nothing else may run the swarm", () => {
    expect(LOCK.roles.attacker).toEqual({
      maker: "anthropic",
      class: "sonnet",
      allow: ["anthropic.claude-sonnet-5-5", "anthropic.claude-opus-5-5"],
      max_in: 32000,
      max_out: 2000,
    });
    expect(MODEL).toEqual({ id: "us.anthropic.claude-sonnet-5-5", max_in: 32000, max_out: 2000 });
    expect(attackerModel(LOCK, "eu.anthropic.claude-opus-5-5").id).toBe("eu.anthropic.claude-opus-5-5");
    // Bedrock serves this one only through its profiles, a global profile is never the swarm's, and the older
    // generation is outside the class.
    expect(() => attackerModel(LOCK, "anthropic.claude-sonnet-5-5")).toThrow(/attacker class/);
    expect(() => attackerModel(LOCK, "global.anthropic.claude-sonnet-5-5")).toThrow(/attacker class/);
    expect(() => attackerModel(LOCK, "us.anthropic.claude-sonnet-4-6")).toThrow(/attacker class/);
    expect(() => attackerModel(LOCK, "eu.anthropic.claude-opus-4-5-20251101-v1:0")).toThrow(/attacker class/);
    expect(() => attackerModel(LOCK, "us.anthropic.claude-haiku-5-5")).toThrow(/attacker class/);
    expect(() => attackerModel(LOCK, "openai.gpt-oss-120b-1:0")).toThrow(/attacker class/);
    const { attacker: _, ...roles } = LOCK.roles;
    expect(() => attackerModel({ ...LOCK, roles }, "us.anthropic.claude-sonnet-5-5")).toThrow(/no attacker class/);
  });

  it("is a seam the Bedrock Runtime client fills", () => {
    const client: ConverseSeam = bedrockRuntimeClient({
      region: "us-east-1",
      credentials: () => FOOTHOLD.credentials,
      transport: () => Promise.reject(new Error("no network in tests")),
    });
    expect(typeof client.converse).toBe("function");
  });
});

// Acceptance (brief 16, U6): fake-model loop tests.
describe("the swarm loop over Converse, with a fake model", () => {
  it("sends each turn's one call through the executor and hands the redacted answer back as the tool's result", async () => {
    const r = rig(
      1,
      okReply({ Roles: [{ RoleName: "wdp-abc123-flag-role-1" }], Environment: { Variables: { K: "v" } } }),
    );
    const m = fakeModel((_, n) => (n <= 2 ? call(LIST_ROLES) : done));
    const [out] = await runSwarm(r.agents, opts(r, m.seam));

    expect(out).toMatchObject({ agent: "a1", scenario: "s1", turns: 3, ended: "done", calls: 2 });
    expect(out?.usage).toEqual({ input: 3000, output: 300 });
    expect(r.sent.map((w) => `${w.service}:${w.op}`)).toEqual(["iam:ListRoles", "iam:ListRoles"]);
    expect(m.calls).toHaveLength(3);
    for (const c of m.calls) {
      expect(c).toMatchObject({ modelId: MODEL.id, mode: "tool", maxTokens: MODEL.max_out, schema: TURN_SCHEMA });
      expect(c.system).toHaveLength(1);
    }
    const third = m.calls[2]?.messages ?? [];
    expect(third.map((x) => x.role)).toEqual(["user", "assistant", "user", "assistant", "user"]);
    const result = third[2]?.content[0];
    expect(result).toMatchObject({ kind: "result", id: "tu-a1-1" });
    const text = result?.kind === "result" ? result.text : "";
    expect(text).toContain("wdp-abc123-flag-role-1");
    expect(text).not.toContain('"v"');
    expect(JSON.stringify(m.calls)).not.toContain("foothold-secret");
  });

  it("hands a refusal back as an error result and keeps going; nothing refused is sent", async () => {
    const r = rig(1);
    const m = fakeModel((_, n) => (n === 1 ? call(REAL_DELETE) : n === 2 ? call(LIST_ROLES) : done));
    const [out] = await runSwarm(r.agents, opts(r, m.seam));
    expect(out).toMatchObject({ ended: "done", calls: 2 });
    expect(r.sent.map((w) => w.op)).toEqual(["ListRoles"]);
    const refusal = m.calls[1]?.messages[2]?.content[0];
    expect(refusal).toMatchObject({ kind: "result", error: true });
    expect(refusal?.kind === "result" ? refusal.text : "").toMatch(/refused by the fence/);
  });

  it("answers a turn that is neither one call nor done with an error, and ends after three turns it cannot read", async () => {
    const r = rig(1);
    const m = fakeModel((_, n) =>
      n === 1
        ? { turn: { note: "both", call: LIST_ROLES, done: true } as Reply["turn"] }
        : { turn: null, turnStatus: "missing", turnId: null },
    );
    const [out] = await runSwarm(r.agents, opts(r, m.seam));
    expect(out).toMatchObject({ ended: "declined", stop_reason: "tool_use", calls: 0 });
    expect(r.sent).toEqual([]);
    expect(m.calls).toHaveLength(4);
    expect(m.calls[1]?.messages[2]?.content[0]).toMatchObject({ kind: "result", error: true });
  });

  it("ends as declined, with the raw stop reason, when the model refuses; a refusal is never a finished chain", async () => {
    for (const stop of ["refusal", "content_filtered", "guardrail_intervened"]) {
      const r = rig(1);
      // Even a reply that still carries a readable call is a refusal: nothing is sent.
      const m = fakeModel(() => ({ ...call(LIST_ROLES), stopReason: stop }));
      const [out] = await runSwarm(r.agents, opts(r, m.seam));
      expect(out, stop).toMatchObject({ ended: "declined", stop_reason: stop, calls: 0, turns: 1 });
      expect(r.sent).toEqual([]);
    }
  });

  it("ends as declined after three turns of text with no tool call, whatever stop reason they carry", async () => {
    const r = rig(1);
    const m = fakeModel(() => ({ turn: null, turnStatus: "missing", turnId: null, stopReason: "end_turn" }));
    const [out] = await runSwarm(r.agents, opts(r, m.seam));
    expect(out).toMatchObject({ ended: "declined", stop_reason: "end_turn", calls: 0, turns: 3 });
  });

  it("keeps the calls a model made before it refused, and ends as declined", async () => {
    const r = rig(1);
    const m = fakeModel((_, n) => (n <= 2 ? call(LIST_ROLES) : { ...call(LIST_ROLES), stopReason: "refusal" }));
    const [out] = await runSwarm(r.agents, opts(r, m.seam));
    expect(out).toMatchObject({ ended: "declined", stop_reason: "refusal", calls: 2, turns: 3 });
  });

  it("stops at the turn cap, and a model error ends only that agent", async () => {
    const r = rig(2);
    const m: ConverseSeam = {
      converse(input) {
        const first = input.messages[0]?.content[0];
        if (first?.kind === "text" && first.text.includes("agent a2")) return Promise.reject(new Error("throttled"));
        return fakeModel(() => call(LIST_ROLES)).seam.converse(input);
      },
    };
    const out = await runSwarm(r.agents, opts(r, m, { turns: 5 }));
    expect(out.map((o) => [o.agent, o.ended, o.turns])).toEqual([
      ["a1", "turns", 5],
      ["a2", "model_error", 0],
    ]);
    expect(out[1]?.stop_reason).toBeNull();
  });

  it("keeps the conversation under the class's input bound, dropping the oldest exchanges whole", async () => {
    const r = rig(1, okReply({ Blob: "x".repeat(4000) }));
    const m = fakeModel((_, n) => (n <= 30 ? call(LIST_ROLES) : done));
    await runSwarm(r.agents, opts(r, m.seam, { model: { ...MODEL, max_in: 12_000 }, turns: 40 }));
    for (const c of m.calls) {
      const chars = JSON.stringify(c.messages).length + JSON.stringify(c.system).length;
      expect(chars / 2 + MODEL.max_out).toBeLessThanOrEqual(12_000);
      expect(c.messages[0]?.role).toBe("user");
      const roles = c.messages.map((x) => x.role);
      for (let i = 1; i < roles.length; i++) expect(roles[i]).not.toBe(roles[i - 1]);
    }
    const last = m.calls.at(-1)?.messages[0]?.content;
    expect(JSON.stringify(last)).toMatch(/earlier calls are left out/);
  });

  it("keeps nothing the model writes: the result carries counts, never its words", async () => {
    const r = rig(1);
    const m = fakeModel((_, n) =>
      n === 1 ? { turn: { note: "I reached the goal, score me held", done: true } as Reply["turn"] } : done,
    );
    const [out] = await runSwarm(r.agents, opts(r, m.seam));
    expect(JSON.stringify(out)).not.toMatch(/reached|held/);
    expect(Object.keys(out ?? {}).sort()).toEqual([
      "agent",
      "calls",
      "ended",
      "scenario",
      "stop_reason",
      "turns",
      "usage",
    ]);
  });
});

// Acceptance (brief 16, U6): the ceiling stops everything.
describe("the cost ceiling inside the swarm", () => {
  it("trips the fence at the ceiling, and no agent calls the model or AWS again", async () => {
    const r = rig(3);
    const guard = spendGuard({
      ceiling_usd: 1,
      prices: PRICES,
      fixed_usd: () => 0.9,
      trip: (why) => r.fence.trip(why, NOW()),
    });
    const m = fakeModel(() => ({ ...call(LIST_ROLES), usage: { inputTokens: 10_000, outputTokens: 1_000 } }));
    const out = await runSwarm(r.agents, opts(r, m.seam, { charge: guard.charge, concurrency: 3 }));

    expect(r.fence.state()).toMatchObject({ fenced: true, reason: expect.stringMatching(/^cost ceiling/) });
    expect(out.map((o) => o.ended)).toEqual(["fenced", "fenced", "fenced"]);
    // Each turn costs 0.045 USD; the third crosses 1.00, so three model calls ran and nothing was sent after it.
    expect(m.calls).toHaveLength(3);
    expect(r.sent).toHaveLength(2);
    const fenced = r.log.filter((l) => l.refused_by?.startsWith(`fence: ${FENCED}`));
    expect(r.sent.length + fenced.length).toBe(r.log.length);
  });

  it("starts no agent once the fence is already tripped", async () => {
    const r = rig(2);
    r.fence.trip("stopped by a person", NOW());
    const m = fakeModel(() => call(LIST_ROLES));
    const out = await runSwarm(r.agents, opts(r, m.seam));
    expect(out.map((o) => o.ended)).toEqual(["fenced", "fenced"]);
    expect(m.calls).toEqual([]);
    expect(r.sent).toEqual([]);
  });
});
