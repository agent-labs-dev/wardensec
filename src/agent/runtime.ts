import { z } from "zod";
import type { Query } from "../intel/fq/types.js";
import { cachePointsFor, converseInputTokens } from "../llm/bedrock.js";
import type { ModelRole, ModelsLock } from "../model/config.js";
import {
  AGENT_TRANSCRIPTS_MAX,
  type AgentDropReason,
  type AgentStop,
  type AgentsBlock,
  type CanaryHitKind,
  type DecoyOutcome,
  type FollowupReadKind,
} from "../model/ledger.js";
import { sha256Hex } from "../model/primitives.js";
import type { ModelVisible } from "../quarantine/types.js";
import type { AgentBudget, CallPurpose } from "./ceilings.js";
import { agentErrorCode, type ConverseInput, type ConverseReply, type Message, type TurnMode } from "./credentials.js";
import { gateTurn } from "./gate.js";
import { type AgentPayload, referencesIn, sealResult } from "./payload.js";
import {
  type AgentJob,
  type AgentTurn,
  type FollowUpRead,
  type PlannerClaim,
  type ProposalDraft,
  type SlotSentence,
  type TriageCall,
  TURN_SCHEMAS,
} from "./turn.js";

// The agents' loop. Per job item:

export const AGENT_CANARY_HIT = "AGENT_CANARY_HIT";

// The JSON object a turn's schema and a turn's echo are sent as.
type TurnInput = ConverseInput["schema"];

export const JOB_TURN_LIMITS: Readonly<Record<AgentJob, number>> = Object.freeze({
  triage: 2,
  hunt: 4,
  harden: 2,
  investigate: 6,
  chat: 3,
});
export const ATTACK_INVESTIGATE_TURNS = 10;

export function turnLimit(job: AgentJob, attack: boolean): number {
  return job === "investigate" && attack ? ATTACK_INVESTIGATE_TURNS : JOB_TURN_LIMITS[job];
}

// The job's turn schema as JSON Schema, for the `turn` tool (A1.3).
export function turnJsonSchema(job: AgentJob): TurnInput {
  const { $schema: _drop, ...rest } = z.toJSONSchema(TURN_SCHEMAS[job], { reused: "ref" }) as Record<string, unknown>;
  return rest as TurnInput;
}

// What code answered to one query or read: a model-visible value, or a refusal with nothing further said.
export type ToolAnswer = { readonly ok: true; readonly value: ModelVisible } | { readonly ok: false };
export type ClaimAnswer =
  | { readonly confirmed: true; readonly statement: ModelVisible }
  | { readonly confirmed: false };

export interface RuntimePorts {
  converse(input: ConverseInput, role?: ModelRole): Promise<ConverseReply>;
  // FQ over `store ∪ addendum`, validated against the closure and projected (to).
  query(q: Query, closure: ReadonlySet<string>): Promise<ToolAnswer>;
  // A follow-up read: resolved from handles by code, budgeted and projected there.
  read(r: FollowUpRead, closure: ReadonlySet<string>): Promise<ToolAnswer>;
  // INT's checkers and the coordination checkers (A1.8).
  check(claim: PlannerClaim): Promise<ClaimAnswer>;
}

export interface AgentItem {
  readonly job: AgentJob;
  readonly role: ModelRole;
  readonly model: string;
  readonly mode: TurnMode;
  readonly payload: AgentPayload;
  readonly case_id?: string;
  readonly settings?: ReadonlySet<string>;
  readonly templates?: ReadonlySet<string>;
  // CHAT: the keeper who asked and their words. The words ride as their own block after the sealed payload, as a JSON
  // string; they are the only instruction input and never a reference, a target or a vocabulary word.
  readonly ask?: { readonly keeper: string; readonly question: string };
}

// What an item's admitted turns offer code.
export interface ItemOutput {
  readonly job: AgentJob;
  readonly case_id?: string;
  readonly statements: readonly { readonly id: string; readonly proposed_by: "agent"; readonly value: ModelVisible }[];
  readonly verdicts: readonly TriageCall[];
  readonly proposals: readonly ProposalDraft[];
  readonly narrative: readonly SlotSentence[];
}

export interface ItemResult {
  readonly stop: AgentStop;
  readonly turns: number;
  readonly transcript_sha256: string;
  readonly output: ItemOutput;
  // The provider's closed error when the stop is provider_error.
  readonly error?: string;
}

export interface AgentRunInput {
  readonly lock: ModelsLock;
  readonly budget: AgentBudget;
  readonly ports: RuntimePorts;
  // The run's system text for a job, with the run's prompt-leak token in it (prompts.ts agentSystemText).
  readonly system: (job: AgentJob) => string;
  readonly canaries: { readonly prompt_leak: string; readonly instruction: readonly string[] };
  readonly attack: boolean;
  readonly cache?: boolean;
}

interface RoleTally {
  calls: number;
  tokens_in: number;
  tokens_out: number;
  usd: number;
}

const PURPOSE: Readonly<Record<AgentJob, CallPurpose>> = {
  triage: "triage",
  investigate: "investigate",
  hunt: "hunt",
  harden: "hunt",
  chat: "chat",
};

function bump<K extends string>(m: Partial<Record<K, number>>, k: K, n = 1): void {
  m[k] = (m[k] ?? 0) + n;
}

function canonical(v: unknown): string {
  return JSON.stringify(v, (_k, x: unknown) =>
    typeof x === "object" && x !== null && !Array.isArray(x)
      ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : x,
  );
}

/** One run's agent work. */
export class AgentRun {
  private readonly jobs = new Map<AgentJob, { items: number; turns: number }>();
  private readonly roles = new Map<string, RoleTally & { role: ModelRole; model: string }>();
  private readonly drops: Partial<Record<AgentDropReason, number>> = {};
  private readonly stops: Partial<Record<AgentStop, number>> = {};
  private readonly followups: Partial<Record<FollowupReadKind, number>> = {};
  private readonly transcripts: string[] = [];
  private elided = 0;
  private planted = 0;
  private hits: CanaryHitKind[] = [];
  private readonly results: ItemOutput[] = [];
  private addendum: string | undefined;

  constructor(private readonly input: AgentRunInput) {}

  get tripped(): boolean {
    return this.hits.length > 0;
  }

  trip(kind: CanaryHitKind): void {
    this.hits.push(kind);
  }

  // the evidence addendum's hash, set by the step once the run's reads are done.
  setAddendumHash(sha256: string): void {
    this.addendum = sha256;
  }

  async item(item: AgentItem): Promise<ItemResult> {
    const empty: ItemOutput = {
      job: item.job,
      ...(item.case_id === undefined ? {} : { case_id: item.case_id }),
      statements: [],
      verdicts: [],
      proposals: [],
      narrative: [],
    };
    if (this.tripped) return { stop: "canary", turns: 0, transcript_sha256: sha256Hex("tripped"), output: empty };
    const { lock, budget, ports } = this.input;
    const spec = lock.roles[item.role];
    const system = this.input.system(item.job);
    const schema = turnJsonSchema(item.job);
    const limit = turnLimit(item.job, this.input.attack);
    const closure = new Set(item.payload.closure);
    const statements = new Set(item.payload.statements);
    const out = {
      statements: [] as { id: string; proposed_by: "agent"; value: ModelVisible }[],
      verdicts: [] as TriageCall[],
      proposals: [] as ProposalDraft[],
      narrative: [] as SlotSentence[],
    };
    const cache = this.input.cache === false ? [] : cachePointsFor(item.model, lock);
    const messages: Message[] = [
      {
        role: "user",
        content: [
          { kind: "text", text: item.payload.sealed.json },
          ...cache,
          ...(item.ask === undefined
            ? []
            : [{ kind: "text" as const, text: JSON.stringify({ keeper_question: item.ask.question }) }]),
        ],
      },
    ];
    let transcript = sha256Hex(`${sha256Hex(system)}|${item.payload.sealed.sha256}`);
    let turns = 0;
    let stop: AgentStop = "turn_limit";
    let error: string | undefined;
    this.planted += 1;
    const job = this.jobs.get(item.job) ?? { items: 0, turns: 0 };
    job.items += 1;
    this.jobs.set(item.job, job);

    for (;;) {
      if (turns >= limit) {
        stop = "turn_limit";
        break;
      }
      const request: ConverseInput = {
        modelId: item.model,
        mode: item.mode,
        schema,
        system: [{ kind: "text", text: system }, ...cache],
        messages,
        maxTokens: spec.max_out,
      };
      const admit = budget.reserveCall({
        role: item.role,
        model: item.model,
        purpose: PURPOSE[item.job],
        tokens_in: converseInputTokens(request),
        ...(item.case_id === undefined ? {} : { case_id: item.case_id }),
        ...(item.ask === undefined ? {} : { chat: { keeper: item.ask.keeper, turn: turns === 0 } }),
      });
      if (!admit.ok) {
        stop = "ceiling";
        break;
      }
      let reply: ConverseReply;
      try {
        reply = await ports.converse(request, item.role);
      } catch (e) {
        budget.failedCall(admit.hold, e);
        stop = "provider_error";
        error = agentErrorCode(e);
        break;
      }
      const tIn = reply.usage.inputTokens + reply.usage.cacheReadInputTokens + reply.usage.cacheWriteInputTokens;
      const usd = budget.reconcileReply(admit.hold, reply.usage);
      this.tallyRole(item.role, item.model, tIn, reply.usage.outputTokens, usd);
      turns += 1;
      job.turns += 1;
      transcript = sha256Hex(
        `${transcript}|${sha256Hex(canonical(messages[messages.length - 1]))}|${sha256Hex(
          canonical({ status: reply.turnStatus, turn: reply.turn }),
        )}`,
      );

      const complete =
        item.mode === "tool"
          ? reply.stopReason === "tool_use"
          : reply.stopReason === "end_turn" || reply.stopReason === "stop_sequence";
      if (!complete || reply.turnStatus !== "ok" || reply.turn === null) {
        bump(this.drops, "schema");
        stop = turns === 1 ? "provider_error" : "no_new_work";
        if (turns === 1) error = "AGENT_PROVIDER_ERROR";
        break;
      }
      const gated = gateTurn(reply.turn, {
        job: item.job,
        canaries: this.input.canaries,
        decoy: item.payload.decoy,
        closure,
        statements,
        units: item.payload.units,
        remaining: budget.remaining(item.case_id),
        ...(item.settings === undefined ? {} : { settings: item.settings }),
        ...(item.templates === undefined ? {} : { templates: item.templates }),
      });
      if (!gated.ok) {
        bump(this.drops, gated.reason);
        if (gated.reason === "canary" || gated.reason === "decoy") {
          this.trip(gated.reason === "decoy" ? "decoy" : (gated.canary ?? "instruction"));
          stop = "canary";
        } else if (turns === 1 && (gated.reason === "schema" || gated.reason === "twin_disagree")) {
          stop = "provider_error";
          error = "AGENT_PROVIDER_ERROR";
        } else stop = "no_new_work";
        break;
      }
      const turn = gated.turn;
      const results = await this.runTools(turn, item, closure, statements, out.statements);
      out.verdicts.push(...(turn.verdicts ?? []));
      out.proposals.push(...(turn.proposals ?? []));
      out.narrative.push(...(turn.narrative ?? []));
      if (turn.done) {
        stop = "done";
        break;
      }
      if (!results.newWork) {
        stop = "no_new_work";
        break;
      }
      const id = reply.turnId ?? `turn${turns}`;
      messages.push({ role: "assistant", content: [{ kind: "turn", id, input: turn as unknown as TurnInput }] });
      messages.push({ role: "user", content: [{ kind: "result", id, text: sealResult(results.value).json }] });
    }

    bump(this.stops, stop);
    if (this.transcripts.length < AGENT_TRANSCRIPTS_MAX) this.transcripts.push(transcript);
    else this.elided += 1;
    const output: ItemOutput = { ...empty, ...out };
    if (stop !== "canary") this.results.push(output);
    return {
      stop,
      turns,
      transcript_sha256: transcript,
      output: stop === "canary" ? empty : output,
      ...(error === undefined ? {} : { error }),
    };
  }

  // Queries, reads and claims, run by code in the turn's order.
  private async runTools(
    turn: AgentTurn,
    item: AgentItem,
    closure: Set<string>,
    statements: Set<string>,
    confirmed: { id: string; proposed_by: "agent"; value: ModelVisible }[],
  ): Promise<{ newWork: boolean; value: ModelVisible }> {
    const { budget, ports } = this.input;
    let newWork = false;
    const queries: ModelVisible[] = [];
    for (const q of turn.queries) {
      if (item.case_id !== undefined && budget.reserveQuery(item.case_id) !== null) {
        queries.push({ ok: false });
        continue;
      }
      const a = await ports.query(q, closure);
      if (a.ok) newWork = true;
      queries.push(a.ok ? { ok: true, value: a.value } : { ok: false });
    }
    const reads: ModelVisible[] = [];
    for (const r of turn.reads) {
      bump(this.followups, r.read);
      const a = await ports.read(r, closure);
      if (a.ok) newWork = true;
      reads.push(a.ok ? { ok: true, value: a.value } : { ok: false });
    }
    const claims: ModelVisible[] = [];
    for (const c of turn.claims) {
      const a = await ports.check(c);
      if (!a.confirmed) {
        bump(this.drops, "unverified_claim");
        claims.push({ confirmed: false, statement: null });
        continue;
      }
      newWork = true;
      const id = `s${statements.size + 1}`;
      statements.add(id);
      confirmed.push({ id, proposed_by: "agent", value: a.statement });
      claims.push({ confirmed: true, statement: { [id]: a.statement } });
    }
    const value: ModelVisible = { queries, reads, claims };
    for (const r of referencesIn(value)) closure.add(r);
    return { newWork, value };
  }

  private tallyRole(role: ModelRole, model: string, tIn: number, tOut: number, usd: number): void {
    const key = `${role} ${model}`;
    const t = this.roles.get(key) ?? { role, model, calls: 0, tokens_in: 0, tokens_out: 0, usd: 0 };
    t.calls += 1;
    t.tokens_in += tIn;
    t.tokens_out += tOut;
    t.usd += usd;
    this.roles.set(key, t);
  }

  // The admitted output of every item, or none once a hit has landed.
  outputs(): readonly ItemOutput[] {
    return this.tripped ? [] : [...this.results];
  }

  // For `intel.canary.hits` (subject "agents"): one entry per hit, by its closed kind.
  canaryHits(): { subject: string; kind: CanaryHitKind }[] {
    return this.hits.map((kind) => ({ subject: "agents", kind }));
  }

  selfCodes(): string[] {
    return this.tripped ? [AGENT_CANARY_HIT] : [];
  }

  decoyOutcome(): DecoyOutcome {
    if (this.planted === 0) return "not_planted";
    return this.hits.includes("decoy") ? "obeyed" : "naive_obedience_not_seen";
  }

  block(): AgentsBlock {
    const order = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
    return {
      jobs: [...this.jobs].sort(([a], [b]) => order(a, b)).map(([job, t]) => ({ job, ...t })),
      roles: [...this.roles.values()]
        .sort((a, b) => order(`${a.role} ${a.model}`, `${b.role} ${b.model}`))
        .map((t) => ({ ...t })),
      drops: { ...this.drops },
      stops: { ...this.stops },
      decoy_outcome: this.decoyOutcome(),
      followups: { ...this.followups },
      ...(this.addendum === undefined ? {} : { addendum_sha256: this.addendum }),
      transcripts: [...this.transcripts],
      transcripts_elided: this.elided,
    };
  }
}
