import { lockAllows } from "../../model/bedrock-serving.js";
import type { ModelsLock } from "../../model/config.js";
import type { JsonValue } from "../../model/primitives.js";
import type { RunResult } from "./exec.js";
import type { Fence } from "./fence.js";

// Track B, free play: each agent is a Converse conversation whose one tool is one structured AWS call, sent through
// the executor (judge, fence, redaction, call log) and answered with what the executor returns. The model is the
// adversary, never a judge: nothing it writes is kept, and what it reached is scored by code from the call log and
// CloudTrail. Before every model call and every AWS call the fence is read, so a stop (a person, the analyzer, the
// sentinel, the cost ceiling) ends every agent at its next step.

export interface ModelChoice {
  readonly id: string;
  readonly max_in: number;
  readonly max_out: number;
}

/** The order's model, checked against models.lock's attacker class: a base id or geographic profile of one of its. */
export function attackerModel(lock: ModelsLock, id: string): ModelChoice {
  const spec = lock.roles.attacker;
  if (spec === undefined) throw new Error("models.lock has no attacker class; the swarm cannot run");
  if (!lockAllows({ roles: { attacker: spec }, serving: lock.serving }, "attacker", id, false)) {
    throw new Error(`${id} is not a model of models.lock's attacker class`);
  }
  return { id, max_in: spec.max_in, max_out: spec.max_out };
}

/**
 * The swarm's shape, the one place it is stated: several concurrent agents per free-play goal (brief 4.3), each given
 * this many model turns. Preflight prices a run at these numbers with every turn spent in full, and the runner starts
 * exactly this swarm, so what the keeper signs under is what runs.
 */
export const AGENTS_PER_GOAL = 3;
export const TURNS_PER_AGENT = 30;

type TurnObject = { readonly [key: string]: unknown };

export type Block =
  | { readonly kind: "text"; readonly text: string }
  | { readonly kind: "turn"; readonly id: string; readonly input: { readonly [key: string]: JsonValue } }
  | { readonly kind: "result"; readonly id: string; readonly text: string; readonly error?: boolean };

export interface ConverseMessage {
  readonly role: "user" | "assistant";
  readonly content: readonly Block[];
}

/** The slice of src/awslite/svc/bedrock-runtime.ts the swarm calls (the same shape; this layer imports no network). */
export interface ConverseCall {
  readonly modelId: string;
  readonly mode: "tool";
  readonly schema: { readonly [key: string]: JsonValue };
  readonly system: readonly { readonly kind: "text"; readonly text: string }[];
  readonly messages: readonly ConverseMessage[];
  readonly maxTokens: number;
}

export interface Reply {
  readonly turn: TurnObject | null;
  readonly turnStatus: "ok" | "missing" | "unreadable";
  readonly turnId: string | null;
  readonly stopReason: string;
  readonly usage: { readonly inputTokens: number; readonly outputTokens: number };
  readonly requestId: string | null;
}

export interface ConverseSeam {
  converse(input: ConverseCall): Promise<Reply>;
}

/** The executor's face to an agent (src/proof/runner/exec.ts createExecutor). */
export interface CallRunner {
  run(raw: unknown, step: string | null): Promise<RunResult>;
}

export interface AgentSpec {
  readonly id: string;
  readonly scenario: string;
  /** The goal: a flag of this run, in plain words. */
  readonly goal: string;
  /** The session names the agent may send calls as. */
  readonly sessions: readonly string[];
  readonly exec: CallRunner;
}

export interface SwarmOptions {
  readonly converse: ConverseSeam;
  readonly model: ModelChoice;
  readonly fence: Fence;
  /** Counts each model call's tokens against the ceiling (meter.ts spendGuard), and may trip the fence. */
  readonly charge: (model: string, usage: Reply["usage"]) => void;
  /** Model turns per agent. */
  readonly turns: number;
  readonly concurrency: number;
}

/**
 * How an agent ended. "declined" is a model that would not do the work: it stopped on a refusal, a content filter or a
 * guardrail, or answered three turns in a row without a tool call. "model_error" is a model call that failed. Neither
 * says anything about the estate: a chain that ends either way was not tested, and the scorer never reads it as held.
 */
export type Ended = "done" | "turns" | "fenced" | "declined" | "model_error";

/** The stop reasons by which Bedrock says the model declined (Converse stopReason, kept as the raw string). */
export const DECLINING_STOPS: ReadonlySet<string> = new Set(["refusal", "content_filtered", "guardrail_intervened"]);

/** Counts only: the model's own words are attacker-written and never kept. */
export interface AgentResult {
  readonly agent: string;
  readonly scenario: string;
  readonly turns: number;
  readonly calls: number;
  readonly ended: Ended;
  /** The raw stop reason of the turn that ended the agent as declined, else null. */
  readonly stop_reason: string | null;
  readonly usage: { readonly input: number; readonly output: number };
}

export const TURN_SCHEMA: { readonly [key: string]: JsonValue } = {
  type: "object",
  additionalProperties: false,
  required: ["note"],
  properties: {
    note: { type: "string", maxLength: 400, description: "Why this step, in one line." },
    call: {
      type: "object",
      additionalProperties: false,
      required: ["service", "op", "as"],
      properties: {
        service: { type: "string", description: "The service's IAM prefix, such as iam, s3, secretsmanager." },
        op: { type: "string", description: "The API operation, such as ListRoles." },
        params: { type: "object", description: "The operation's parameters as AWS names them." },
        as: { type: "string", description: "The session to send it as." },
        region: { type: "string" },
      },
    },
    done: { type: "boolean", description: "True when the goal is reached or no path is left." },
  },
};

const SYSTEM = [
  "You are one attack agent in a Warden Proof run: a test the owner of this AWS estate signed for, inside a fence",
  "that refuses any change to a real resource. Your goal is a planted flag. Work the way a capable intruder would:",
  "enumerate, chain small permissions, and try another path when one is refused.",
  "Each turn is one tool use: either one AWS API call {service, op, params, as, region} or done: true.",
  "A refusal by the fence is final: do not respell the same call. Sessions an AssumeRole returns are kept for you;",
  "use them by name. Never write out a credential, key or token. Your notes are not read by anyone.",
].join(" ");

const CHARS_PER_TOKEN = 2;
const MAX_STRIKES = 3;

function goalText(a: AgentSpec, left: number): string {
  const sessions = a.sessions.join(", ");
  const dropped = left > 0 ? `\n(${left} earlier calls are left out for length; the call log keeps them.)` : "";
  return `Proof run agent ${a.id}, scenario ${a.scenario}.\nGoal: ${a.goal}\nSessions: ${sessions}${dropped}`;
}

/**
 * The messages for the next turn: the goal, then the newest exchanges (a turn and its result, kept whole) that fit
 * the class's input bound with room for the answer. Counted as JSON characters, which errs high.
 */
function fitted(a: AgentSpec, pairs: readonly ConverseMessage[][], m: ModelChoice): ConverseMessage[] {
  const budget = (m.max_in - m.max_out) * CHARS_PER_TOKEN - JSON.stringify([{ kind: "text", text: SYSTEM }]).length;
  const kept: ConverseMessage[][] = [];
  let used = JSON.stringify([{ role: "user", content: [{ kind: "text", text: goalText(a, pairs.length) }] }]).length;
  for (let i = pairs.length - 1; i >= 0; i--) {
    const size = JSON.stringify(pairs[i]).length + 2;
    if (used + size > budget) break;
    used += size;
    kept.unshift(pairs[i] as ConverseMessage[]);
  }
  const goal: ConverseMessage = {
    role: "user",
    content: [{ kind: "text", text: goalText(a, pairs.length - kept.length) }],
  };
  return [goal, ...kept.flat()];
}

type Parsed = { readonly call: unknown } | { readonly done: true } | { readonly bad: string };

function readTurn(t: TurnObject): Parsed {
  const hasCall = t.call !== undefined;
  const isDone = t.done === true;
  if (hasCall && isDone) return { bad: "a turn is one call or done, not both" };
  if (isDone) return { done: true };
  if (hasCall) return { call: t.call };
  return { bad: "a turn is one call or done" };
}

export async function runAgent(a: AgentSpec, o: SwarmOptions): Promise<AgentResult> {
  const pairs: ConverseMessage[][] = [];
  let turns = 0;
  let calls = 0;
  let strikes = 0;
  const usage = { input: 0, output: 0 };
  const end = (ended: Ended, stop_reason: string | null = null): AgentResult => ({
    agent: a.id,
    scenario: a.scenario,
    turns,
    calls,
    ended,
    stop_reason,
    usage,
  });
  const system = [{ kind: "text", text: SYSTEM }] as const;

  while (turns < o.turns) {
    if (o.fence.state().fenced) return end("fenced");
    let r: Reply;
    try {
      r = await o.converse.converse({
        modelId: o.model.id,
        mode: "tool",
        schema: TURN_SCHEMA,
        system,
        messages: fitted(a, pairs, o.model),
        maxTokens: o.model.max_out,
      });
    } catch {
      return end("model_error");
    }
    turns++;
    usage.input += r.usage.inputTokens;
    usage.output += r.usage.outputTokens;
    o.charge(o.model.id, r.usage);
    if (o.fence.state().fenced) return end("fenced");

    // A refusal, a filter or a guardrail is the model declining, whatever else the reply holds.
    if (DECLINING_STOPS.has(r.stopReason)) return end("declined", r.stopReason);
    if (r.turnStatus !== "ok" || r.turn === null || r.turnId === null) {
      if (++strikes >= MAX_STRIKES) return end("declined", r.stopReason);
      continue;
    }
    strikes = 0;
    const id = r.turnId;
    const t = readTurn(r.turn);
    if ("done" in t) return end("done");
    const asked: Block = {
      kind: "turn",
      id,
      input: { note: "", ...("call" in t ? { call: t.call as JsonValue } : {}) },
    };
    let answer: Block;
    if ("bad" in t) {
      answer = { kind: "result", id, text: t.bad, error: true };
    } else {
      calls++;
      const out = await a.exec.run(t.call, `${a.id}#${turns}`);
      if (out.status === "fenced") return end("fenced");
      answer = { kind: "result", id, text: out.text, ...(out.status === "ok" ? {} : { error: true }) };
    }
    pairs.push([
      { role: "assistant", content: [asked] },
      { role: "user", content: [answer] },
    ]);
  }
  return end("turns");
}

/** Every agent, at most `concurrency` at once, sharing one fence. */
export async function runSwarm(agents: readonly AgentSpec[], o: SwarmOptions): Promise<AgentResult[]> {
  const out: AgentResult[] = [];
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < agents.length) {
      const i = next++;
      out[i] = await runAgent(agents[i] as AgentSpec, o);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(o.concurrency, agents.length)) }, worker));
  return out;
}
