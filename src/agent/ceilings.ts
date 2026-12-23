import type { Caps } from "../authority/kernel/policykeys/model-target.js";
import { type DaySpend, listCostUsd, type ModelPrices, utcDayKey } from "../llm/spend.js";
import { MAX_PRICE } from "../llm/tiers.js";
import { lockAllows } from "../model/bedrock-serving.js";
import {
  AgentCeilings,
  type AgentMode,
  MODE_CEILING_KEYS,
  type ModeCeilings,
  type ModelRole,
  type ModelsLock,
} from "../model/config.js";
import { type ConverseReply, isUnsentCall } from "./credentials.js";
import { priceOf, reserveMaximum } from "./model-price.js";

// The agents' ceilings, enforced in code.

export const AGENT_BUDGET_REACHED = "AGENT_BUDGET_REACHED";
export const AGENT_STEP_SKIPPED = "AGENT_STEP_SKIPPED";

/** The day's agent budget slice for cases seeded only by customer findings, USD. */
export const CUSTOM_SLICE_USD = 2;

/**
 * The day's agent budget slice for the vulnerability investigations, USD. Its own slice, as the customer slice is:
 * never the attack reserve, so the scanner's daily look at its Fix-now units cannot take a second from an attack.
 */
export const VULN_SLICE_USD = 1;

export type CeilingName =
  | "ledger_unread"
  | "role_not_allowed"
  | "call_tokens"
  | "run_wall"
  | "run_concurrency"
  | "run_calls"
  | "run_tokens"
  | "run_usd"
  | "run_reads"
  | "case_usd"
  | "case_queries"
  | "case_reads"
  | "chat_usd"
  | "chat_turns"
  | "role_day_usd"
  | "day_usd"
  | "day_gb"
  | "custom_usd"
  | "vuln_usd";

// What a case contributes to budgeting: its code status and the two code facts used to order cases. Never model output.
export interface CaseBudgetView {
  id: string;
  status: "active_attack" | "suspected" | "contained" | "closed";
  jewel_reach: boolean;
  still_growing: boolean;
  // Seeded only by customer or ungraduated pack findings (intel/cases.ts customOnly): its own slice, never the reserve.
  custom_only?: boolean;
  // A vulnerability investigation (src/agent/jobs/vulns.ts): its own slice, never the reserve.
  vuln_only?: boolean;
}

export type CallPurpose = "probe" | "triage" | "investigate" | "hunt" | "refute" | "explain" | "chat";

export interface CallRequest {
  role: ModelRole;
  model: string;
  purpose: CallPurpose;
  // The payload's own input estimate (src/llm/tiers.ts estimateTokens); at most the role's max_in.
  tokens_in: number;
  // At most the role's max_out; the role's max_out when absent.
  max_out?: number;
  case_id?: string;
  // A keeper's chat call; `turn` is true on the first call of a new turn.
  chat?: { keeper: string; turn: boolean };
}

export interface CallOutcome {
  model: string;
  tokens_in: number;
  tokens_out: number;
  // Included in tokens_in, with their own rates on a priced lane.
  cache_read?: number;
  cache_write?: number;
  usd: number;
  cached: boolean;
}

export interface BudgetEvent {
  code: typeof AGENT_BUDGET_REACHED;
  ceiling: CeilingName;
  at_ms: number;
  sentence: string;
}

type Source = "pool" | "reserve" | "none";

interface Tally {
  usd: number;
  tokens: number;
  calls: number;
  queries: number;
  reads: number;
  gb: number;
  turns: number;
}

const zero = (): Tally => ({ usd: 0, tokens: 0, calls: 0, queries: 0, reads: 0, gb: 0, turns: 0 });

export interface Hold {
  readonly id: number;
  readonly kind: "call" | "read";
  readonly role?: ModelRole;
  readonly model?: string;
  readonly max_out?: number;
  readonly case_id?: string;
  readonly chat_keeper?: string;
  readonly chat_turn?: boolean;
  readonly source: Source;
  readonly usd: number;
  readonly tokens: number;
  readonly gb: number;
  // Drawn on the customer slice (a custom-only case's call).
  readonly custom?: true;
  // Drawn on the vulnerability slice.
  readonly vuln?: true;
}

export type Admit = { ok: true; hold: Hold } | { ok: false; ceiling: CeilingName; event?: BudgetEvent };

// INVESTIGATE's model for a case: lead only for an active attack that can reach a jewel.
export function investigateRole(c: Pick<CaseBudgetView, "status" | "jewel_reach">): "lead" | "hunt" {
  return c.status === "active_attack" && c.jewel_reach ? "lead" : "hunt";
}

// Ordering for budget priority: jewel reach, then still growing, then id (stable).
function attackOrder(a: CaseBudgetView, b: CaseBudgetView): number {
  if (a.jewel_reach !== b.jewel_reach) return a.jewel_reach ? -1 : 1;
  if (a.still_growing !== b.still_growing) return a.still_growing ? -1 : 1;
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

// What each active_attack case may draw from the reserve today: reserve / max(3, n) each, handed out in priority order
// from what is left after `alreadyUsed`, so when the reserve is short the jewel-reach cases are served first.
export function attackShares(
  cases: readonly CaseBudgetView[],
  reserveUsd: number,
  alreadyUsed = 0,
): Map<string, number> {
  const active = cases
    .filter((c) => c.status === "active_attack" && c.custom_only !== true && c.vuln_only !== true)
    .sort(attackOrder);
  const out = new Map<string, number>();
  const share = reserveUsd / Math.max(3, active.length);
  let left = Math.max(0, reserveUsd - alreadyUsed);
  for (const c of active) {
    const give = Math.min(share, left);
    out.set(c.id, give);
    left -= give;
  }
  return out;
}

// The words shown when the day's model budget is spent (A1.11).
export function budgetReachedSentence(atMs: number): string {
  const hhmm = new Date(atMs).toISOString().slice(11, 16);
  return `Agent budget for today reached at ${hhmm} UTC; rules, cases and response continue without model help until 00:00 UTC`;
}

// Who may make a ceiling change: lowering is any keeper, except lowering the
// attack reserve or the follow-up gigabytes below their defaults, which starve attack investigations and so need a
// signature; raising anything is a signed `standard` decision.
export type CeilingChangeAuthority = "none" | "any_keeper" | "signed_quiet" | "signed_standard";

export function ceilingChangeAuthority(
  before: AgentCeilings,
  after: AgentCeilings,
  defaults: AgentCeilings,
): { authority: CeilingChangeAuthority; raised: string[]; lowered: string[] } {
  const raised: string[] = [];
  const lowered: string[] = [];
  let starves = false;
  const compare = (path: string, b: number | undefined, a: number | undefined, floor?: number): void => {
    // An absent per-role ceiling is no ceiling: adding one lowers, removing one raises.
    const bv = b ?? Number.POSITIVE_INFINITY;
    const av = a ?? Number.POSITIVE_INFINITY;
    if (av > bv) raised.push(path);
    else if (av < bv) {
      lowered.push(path);
      if (floor !== undefined && av < floor) starves = true;
    }
  };
  for (const mode of ["normal", "attack"] as const) {
    for (const k of MODE_CEILING_KEYS) {
      compare(`${mode}.${k}`, before[mode][k], after[mode][k], k === "day_gb_scanned" ? defaults[mode][k] : undefined);
    }
  }
  compare("day_usd", before.day_usd, after.day_usd);
  compare("attack_reserve_usd", before.attack_reserve_usd, after.attack_reserve_usd, defaults.attack_reserve_usd);
  for (const role of ["lead", "triage", "hunt", "refuter"] as const) {
    compare(`role_day_usd.${role}`, before.role_day_usd[role], after.role_day_usd[role]);
  }
  const authority: CeilingChangeAuthority =
    raised.length > 0 ? "signed_standard" : starves ? "signed_quiet" : lowered.length > 0 ? "any_keeper" : "none";
  return { authority, raised, lowered };
}

export interface AgentBudgetInput {
  ceilings: AgentCeilings;
  lock: ModelsLock;
  prices: ModelPrices | null;
  signedModels?: Readonly<Partial<Record<ModelRole, string>>>;
  /** A verified backing model used only for pricing. The invoke identity remains the signed choice. */
  signedModelBackings?: Readonly<Partial<Record<ModelRole, string>>>;
  signedModelPrices?: Readonly<Partial<Record<ModelRole, Caps["price"]>>>;
  // Today's spend before this run, from the chained ledger (src/llm/spend.ts deriveDaySpend).
  daySpend: DaySpend;
  // The checks function's one-token Bedrock probes on a UTC day (src/checks/catalogue.ts probeSpend, from its probe
  // claims): billed to the same account, so they count against the day as the ledger's spend does.
  check_probes?: { day: string; usd: number };
  cases: readonly CaseBudgetView[];
  // Attack mode as code decided it (src/agent/attack-mode.ts): on for 2 ticks after the last active case.
  attack_mode?: boolean;
  // The customer slice's size (USD a day); CUSTOM_SLICE_USD when absent.
  custom_slice_usd?: number;
  // The vulnerability slice's size (USD a day); VULN_SLICE_USD when absent.
  vuln_slice_usd?: number;
  runId: string;
  runStartMs: number;
  clock?: () => number;
}

export class AgentBudget {
  readonly mode: AgentMode;
  private readonly c: AgentCeilings;
  private readonly lock: ModelsLock;
  private readonly signedModels: AgentBudgetInput["signedModels"];
  private readonly signedModelBackings: AgentBudgetInput["signedModelBackings"];
  private readonly signedModelPrices: AgentBudgetInput["signedModelPrices"];
  private readonly prices: ModelPrices | null;
  private readonly clock: () => number;
  private readonly runStart: number;
  private readonly ledgerOk: boolean;
  private readonly day: string;
  private readonly cases = new Map<string, CaseBudgetView>();
  private readonly shares: Map<string, number>;
  private readonly run = zero();
  private readonly perCase = new Map<string, Tally>();
  private readonly caseReserve = new Map<string, number>();
  private readonly chats = new Map<string, Tally>();
  private readonly roles = new Map<ModelRole, number>();
  private pool = 0;
  private reserveUsed = 0;
  private dayGb = 0;
  private priorGb = 0;
  private readonly priorChats = new Map<string, { usd: number; turns: number }>();
  private inflight = 0;
  private nextId = 1;
  private readonly open = new Map<number, Hold & { calls: number; reads: number }>();
  private reached: BudgetEvent | null = null;
  private readonly customSlice: number;
  private customUsed = 0;
  private priorCustom = 0;
  private readonly vulnSlice: number;
  private vulnUsed = 0;
  private priorVuln = 0;

  constructor(input: AgentBudgetInput) {
    this.c = input.ceilings;
    this.lock = input.lock;
    this.signedModels = input.signedModels;
    this.signedModelBackings = input.signedModelBackings;
    this.signedModelPrices = input.signedModelPrices;
    this.prices = input.prices;
    this.clock = input.clock ?? (() => Date.now());
    this.runStart = input.runStartMs;
    for (const k of input.cases) this.cases.set(k.id, k);
    this.mode =
      input.attack_mode === true || input.cases.some((k) => k.status === "active_attack") ? "attack" : "normal";
    this.day = utcDayKey(new Date(input.runStartMs));
    this.ledgerOk = input.daySpend.ok && input.daySpend.day === this.day;
    // What the ledger says was spent today counts against the pool first, and only its excess against the reserve: the
    // ledger does not say which a call drew on, so the reading that leaves the least is the one taken.
    const probes = input.check_probes;
    const probeUsd =
      probes !== undefined && probes.day === this.day && Number.isFinite(probes.usd) && probes.usd > 0 ? probes.usd : 0;
    const prior = (input.daySpend.ok ? input.daySpend.usd : 0) + probeUsd;
    this.pool = Math.min(prior, this.c.day_usd);
    this.reserveUsed = Math.max(0, prior - this.c.day_usd);
    // The day's GB and each keeper's chat use start where earlier runs that day left them. An unread ledger seeds
    // nothing, and `ledger_unread` then refuses every call and read, chat included.
    if (input.daySpend.ok) {
      this.priorGb = input.daySpend.gb;
      this.dayGb = input.daySpend.gb;
      for (const [keeper, t] of input.daySpend.chats) {
        this.priorChats.set(keeper, { usd: t.usd, turns: t.turns });
        this.chats.set(keeper, { ...zero(), usd: t.usd, turns: t.turns });
      }
    }
    this.shares = attackShares(input.cases, this.c.attack_reserve_usd, this.reserveUsed);
    this.customSlice = Math.max(0, input.custom_slice_usd ?? CUSTOM_SLICE_USD);
    // Earlier runs' customer-slice spend that day, as the ledger carries it; already inside the pool's prior.
    const priorCustom = input.daySpend.ok ? (input.daySpend.custom_usd ?? 0) : 0;
    this.priorCustom = Number.isFinite(priorCustom) && priorCustom > 0 ? priorCustom : 0;
    this.customUsed = this.priorCustom;
    this.vulnSlice = Math.max(0, input.vuln_slice_usd ?? VULN_SLICE_USD);
    const priorVuln = input.daySpend.ok ? (input.daySpend.vuln_usd ?? 0) : 0;
    this.priorVuln = Number.isFinite(priorVuln) && priorVuln > 0 ? priorVuln : 0;
    this.vulnUsed = this.priorVuln;
  }

  private vulnCase(caseId: string | undefined): boolean {
    return caseId !== undefined && this.cases.get(caseId)?.vuln_only === true;
  }

  private customCase(caseId: string | undefined): boolean {
    return caseId !== undefined && this.cases.get(caseId)?.custom_only === true;
  }

  private ceilingsFor(caseId: string | undefined): ModeCeilings {
    const k = caseId === undefined ? undefined : this.cases.get(caseId);
    return k?.status === "active_attack" ? this.c.attack : this.c.normal;
  }

  private runCeilings(): ModeCeilings {
    return this.c[this.mode];
  }

  private refuse(ceiling: CeilingName): Admit {
    if (ceiling === "day_usd" || ceiling === "day_gb") {
      if (this.reached === null) {
        const at = this.clock();
        this.reached = { code: AGENT_BUDGET_REACHED, ceiling, at_ms: at, sentence: budgetReachedSentence(at) };
        return { ok: false, ceiling, event: this.reached };
      }
    }
    return { ok: false, ceiling };
  }

  // The day's budget event, once raised; the run reports it once.
  budgetReached(): BudgetEvent | null {
    return this.reached;
  }

  remainingWallMs(): number {
    return Math.max(0, this.runCeilings().run_wall_ms - (this.clock() - this.runStart));
  }

  worstCaseUsd(model: string, tokensIn: number, maxOut: number, role?: ModelRole): number {
    const signed = role !== undefined && this.signedModels?.[role] === model;
    const price = signed ? this.signedModelPrices?.[role] : undefined;
    if (price?.mode === "strict") return reserveMaximum({ price }, tokensIn, maxOut).microusd / 1_000_000;
    const backing = signed ? this.signedModelBackings?.[role] : undefined;
    const listed =
      this.prices && listCostUsd(this.prices, { model: backing ?? model, tokens_in: tokensIn, tokens_out: maxOut });
    // Explicit token-only choices still draw on the run and signed token limits when unpriced.
    return (
      listed ??
      (price?.mode === "tokens-only" ? 0 : (tokensIn * MAX_PRICE.prompt + maxOut * MAX_PRICE.completion) / 1_000_000)
    );
  }

  private common(): CeilingName | null {
    if (!this.ledgerOk) return "ledger_unread";
    if (this.remainingWallMs() <= 0) return "run_wall";
    if (this.inflight >= this.runCeilings().run_concurrency) return "run_concurrency";
    return null;
  }

  reserveCall(req: CallRequest): Admit {
    const early = this.common();
    if (early !== null) return this.refuse(early);
    const spec = this.lock.roles[req.role];
    const allowed =
      this.signedModels === undefined
        ? lockAllows(this.lock, req.role, req.model)
        : this.signedModels[req.role] === req.model;
    if (!allowed) return this.refuse("role_not_allowed");
    if (req.purpose === "investigate") {
      const k = req.case_id === undefined ? undefined : this.cases.get(req.case_id);
      if (req.role === "lead" && (k === undefined || investigateRole(k) !== "lead"))
        return this.refuse("role_not_allowed");
    }
    const maxOut = req.max_out ?? spec.max_out;
    if (
      !Number.isInteger(req.tokens_in) ||
      !Number.isInteger(maxOut) ||
      req.tokens_in < 0 ||
      maxOut < 1 ||
      req.tokens_in > spec.max_in ||
      maxOut > spec.max_out
    )
      return this.refuse("call_tokens");
    // A signed zero budget stops the installation's model calls, including probes and attack cases.
    if (this.signedModels !== undefined && this.c.day_usd === 0) return this.refuse("day_usd");
    const usd = this.worstCaseUsd(req.model, req.tokens_in, maxOut, req.role);
    const tokens = req.tokens_in + maxOut;
    const run = this.runCeilings();
    if (this.run.calls + 1 > run.run_calls) return this.refuse("run_calls");
    if (this.run.tokens + tokens > run.run_tokens) return this.refuse("run_tokens");
    if (this.run.usd + usd > run.run_usd) return this.refuse("run_usd");
    if (req.case_id !== undefined) {
      const cc = this.ceilingsFor(req.case_id);
      const t = this.perCase.get(req.case_id) ?? zero();
      if (t.usd + usd > cc.case_usd) return this.refuse("case_usd");
    }
    if (req.chat !== undefined) {
      const t = this.chats.get(req.chat.keeper) ?? zero();
      if (t.usd + usd > run.chat_day_usd) return this.refuse("chat_usd");
      if (req.chat.turn && t.turns + 1 > run.chat_day_turns) return this.refuse("chat_turns");
    }
    const custom = this.customCase(req.case_id);
    if (custom && this.customUsed + usd > this.customSlice) return this.refuse("custom_usd");
    const vuln = this.vulnCase(req.case_id);
    if (vuln && this.vulnUsed + usd > this.vulnSlice) return this.refuse("vuln_usd");
    const roleCap = this.c.role_day_usd[req.role];
    if (roleCap !== undefined && (this.roles.get(req.role) ?? 0) + usd > roleCap) return this.refuse("role_day_usd");
    const source = this.sourceFor(req.case_id, usd);
    if (source === null) return this.refuse("day_usd");

    const hold = {
      id: this.nextId++,
      kind: "call" as const,
      role: req.role,
      model: req.model,
      max_out: maxOut,
      source,
      usd,
      tokens,
      gb: 0,
      calls: 1,
      reads: 0,
    };
    if (req.case_id !== undefined) Object.assign(hold, { case_id: req.case_id });
    if (req.chat !== undefined) Object.assign(hold, { chat_keeper: req.chat.keeper, chat_turn: req.chat.turn });
    if (custom) Object.assign(hold, { custom: true });
    if (vuln) Object.assign(hold, { vuln: true });
    this.book(hold, 1);
    this.inflight += 1;
    this.open.set(hold.id, hold);
    return { ok: true, hold };
  }

  // Where a call's money comes from: an active_attack case draws on its reserve share first, then the pool; every other
  // call on the pool alone. null when neither has room.
  private sourceFor(caseId: string | undefined, usd: number): Source | null {
    // A custom-only case never has a reserve share (attackShares leaves it out); this holds it here as well.
    const share =
      caseId === undefined || this.customCase(caseId) || this.vulnCase(caseId) ? undefined : this.shares.get(caseId);
    if (share !== undefined && caseId !== undefined) {
      const used = this.caseReserve.get(caseId) ?? 0;
      if (used + usd <= share && this.reserveUsed + usd <= this.c.attack_reserve_usd) return "reserve";
    }
    if (this.pool + usd <= this.c.day_usd) return "pool";
    return null;
  }

  // An FQ query on behalf of a case: counted, never priced.
  reserveQuery(caseId: string): CeilingName | null {
    if (!this.ledgerOk) return "ledger_unread";
    const t = this.tally(this.perCase, caseId);
    if (t.queries + 1 > this.ceilingsFor(caseId).case_queries) return "case_queries";
    t.queries += 1;
    return null;
  }

  // A follow-up read on behalf of a case, held at its largest scan.
  reserveRead(caseId: string, maxGb: number): Admit {
    const early = this.common();
    if (early !== null) return this.refuse(early);
    if (!(maxGb >= 0) || !Number.isFinite(maxGb)) return this.refuse("day_gb");
    const run = this.runCeilings();
    if (this.run.reads + 1 > run.run_reads) return this.refuse("run_reads");
    const t = this.perCase.get(caseId) ?? zero();
    if (t.reads + 1 > this.ceilingsFor(caseId).case_reads) return this.refuse("case_reads");
    if (this.dayGb + maxGb > run.day_gb_scanned) return this.refuse("day_gb");
    const hold = {
      id: this.nextId++,
      kind: "read" as const,
      case_id: caseId,
      source: "none" as const,
      usd: 0,
      tokens: 0,
      gb: maxGb,
      calls: 0,
      reads: 1,
    };
    this.book(hold, 1);
    this.inflight += 1;
    this.open.set(hold.id, hold);
    return { ok: true, hold };
  }

  // What a case may still ask for (the turn gate's budget check).
  remaining(caseId: string | undefined): { queries: number; reads: number } {
    const run = this.runCeilings();
    const runReads = Math.max(0, run.run_reads - this.run.reads);
    if (caseId === undefined) return { queries: Number.MAX_SAFE_INTEGER, reads: runReads };
    const cc = this.ceilingsFor(caseId);
    const t = this.perCase.get(caseId) ?? zero();
    return {
      queries: Math.max(0, cc.case_queries - t.queries),
      reads: Math.min(runReads, Math.max(0, cc.case_reads - t.reads)),
    };
  }

  reconcileReply(hold: Hold, usage: ConverseReply["usage"]): number {
    return this.reconcileCall(hold, {
      model: hold.model as string,
      tokens_in: usage.inputTokens + usage.cacheReadInputTokens + usage.cacheWriteInputTokens,
      cache_read: usage.cacheReadInputTokens,
      cache_write: usage.cacheWriteInputTokens,
      tokens_out: usage.outputTokens,
      usd: 0,
      cached: false,
    });
  }

  // After the call: the hold is replaced by what it cost.
  reconcileCall(hold: Hold, outcome: CallOutcome): number {
    const h = this.take(hold, "call");
    const price = h.role === undefined ? undefined : this.signedModelPrices?.[h.role];
    const cacheRead = outcome.cache_read ?? 0;
    const cacheWrite = outcome.cache_write ?? 0;
    const estimate =
      price?.mode === "strict"
        ? priceOf(
            { price },
            { input: outcome.tokens_in - cacheRead - cacheWrite, output: outcome.tokens_out, cacheRead, cacheWrite },
          ) / 1_000_000
        : this.signedModels !== undefined
          ? this.worstCaseUsd(h.model ?? outcome.model, outcome.tokens_in, outcome.tokens_out, h.role)
          : ((this.prices && listCostUsd(this.prices, outcome)) ?? 0);
    const usd = outcome.cached ? 0 : Math.max(outcome.usd, estimate);
    this.book(h, -1);
    this.book({ ...h, usd, tokens: outcome.tokens_in + outcome.tokens_out }, 1);
    return usd;
  }

  reconcileRead(hold: Hold, gbScanned: number): void {
    const h = this.take(hold, "read");
    this.book(h, -1);
    this.book({ ...h, gb: Math.max(0, gbScanned) }, 1);
  }

  // A call whose billing is unknown (timed out, connection lost): the worst case stays booked.
  abandon(hold: Hold): void {
    this.take(hold, hold.kind);
  }

  failedCall(hold: Hold, error: unknown): void {
    if (isUnsentCall(error)) this.cancel(hold);
    else this.abandon(hold);
  }

  // A call or read never sent: its hold is released whole.
  cancel(hold: Hold): void {
    this.book(this.take(hold, hold.kind), -1);
  }

  private take(hold: Hold, kind: Hold["kind"]): Hold & { calls: number; reads: number } {
    const h = this.open.get(hold.id);
    if (h === undefined || h.kind !== kind) throw new Error("ceilings: hold is not open");
    this.open.delete(hold.id);
    this.inflight -= 1;
    return h;
  }

  private tally(m: Map<string, Tally>, key: string): Tally {
    let t = m.get(key);
    if (t === undefined) {
      t = zero();
      m.set(key, t);
    }
    return t;
  }

  private book(h: Hold & { calls: number; reads: number }, sign: 1 | -1): void {
    const add = (t: Tally): void => {
      t.usd += sign * h.usd;
      t.tokens += sign * h.tokens;
      t.calls += sign * h.calls;
      t.reads += sign * h.reads;
    };
    add(this.run);
    if (h.case_id !== undefined) add(this.tally(this.perCase, h.case_id));
    if (h.chat_keeper !== undefined) {
      const chat = this.tally(this.chats, h.chat_keeper);
      add(chat);
      if (h.chat_turn) chat.turns += sign;
    }
    if (h.role !== undefined) this.roles.set(h.role, (this.roles.get(h.role) ?? 0) + sign * h.usd);
    if (h.source === "pool") this.pool += sign * h.usd;
    if (h.source === "reserve" && h.case_id !== undefined) {
      this.reserveUsed += sign * h.usd;
      this.caseReserve.set(h.case_id, (this.caseReserve.get(h.case_id) ?? 0) + sign * h.usd);
    }
    this.dayGb += sign * h.gb;
    if (h.custom === true) this.customUsed += sign * h.usd;
    if (h.vuln === true) this.vulnUsed += sign * h.usd;
  }

  /**
   * This run's own share of the per-day ceilings, for its ledger record's intel block: the follow-up GB its reads
   * scanned and each keeper's chat dollars and turns, net of what earlier runs that day had already used.
   */
  dayBlock(): {
    gb: number;
    custom_usd: number;
    vuln_usd: number;
    chats: { keeper: string; usd: number; turns: number }[];
  } {
    const chats: { keeper: string; usd: number; turns: number }[] = [];
    for (const [keeper, t] of this.chats) {
      const p = this.priorChats.get(keeper) ?? { usd: 0, turns: 0 };
      const usd = Math.max(0, t.usd - p.usd);
      const turns = Math.max(0, t.turns - p.turns);
      if (usd > 0 || turns > 0) chats.push({ keeper, usd, turns });
    }
    chats.sort((a, b) => (a.keeper < b.keeper ? -1 : a.keeper > b.keeper ? 1 : 0));
    return {
      gb: Math.max(0, this.dayGb - this.priorGb),
      custom_usd: Math.max(0, this.customUsed - this.priorCustom),
      vuln_usd: Math.max(0, this.vulnUsed - this.priorVuln),
      chats,
    };
  }

  // What has been booked and held so far, for the run's ledger block and the tests.
  snapshot(): {
    run: Readonly<Tally>;
    pool_usd: number;
    reserve_usd: number;
    custom_usd: number;
    vuln_usd: number;
    day_gb: number;
    inflight: number;
    cases: ReadonlyMap<string, Readonly<Tally> & { reserve_usd: number }>;
    chats: ReadonlyMap<string, Readonly<Tally>>;
    roles: ReadonlyMap<ModelRole, number>;
    shares: ReadonlyMap<string, number>;
  } {
    const cases = new Map<string, Tally & { reserve_usd: number }>();
    for (const [id, t] of this.perCase) cases.set(id, { ...t, reserve_usd: this.caseReserve.get(id) ?? 0 });
    for (const [id, r] of this.caseReserve) if (!cases.has(id)) cases.set(id, { ...zero(), reserve_usd: r });
    return {
      run: { ...this.run },
      pool_usd: this.pool,
      reserve_usd: this.reserveUsed,
      custom_usd: this.customUsed,
      vuln_usd: this.vulnUsed,
      day_gb: this.dayGb,
      inflight: this.inflight,
      cases,
      chats: new Map([...this.chats].map(([k, t]) => [k, { ...t }])),
      roles: new Map(this.roles),
      shares: new Map(this.shares),
    };
  }
}

// Single flight (A1.11).
export interface LeaseStore {
  tryAcquire(owner: string, nowMs: number, ttlMs: number): { ok: true } | { ok: false; holder: string };
  release(owner: string): void;
}

export class MemoryLeaseStore implements LeaseStore {
  private held: { owner: string; until: number } | null = null;

  tryAcquire(owner: string, nowMs: number, ttlMs: number): { ok: true } | { ok: false; holder: string } {
    if (this.held !== null && this.held.until > nowMs) return { ok: false, holder: this.held.owner };
    this.held = { owner, until: nowMs + ttlMs };
    return { ok: true };
  }

  release(owner: string): void {
    if (this.held?.owner === owner) this.held = null;
  }
}

export type FlightResult =
  | { started: true; release: () => void }
  | { started: false; code: typeof AGENT_STEP_SKIPPED; held_by: string };

// Starts the agents step for `runId` unless another run holds it. The lease lasts the longest wall a run may have, so a
// crashed holder never blocks a later tick for longer than that.
export function startAgentsStep(store: LeaseStore, runId: string, nowMs: number): FlightResult {
  const got = store.tryAcquire(runId, nowMs, AGENT_STEP_LEASE_MS);
  if (!got.ok) return { started: false, code: AGENT_STEP_SKIPPED, held_by: got.holder };
  return { started: true, release: () => store.release(runId) };
}

export const AGENT_STEP_LEASE_MS = 600_000;

// The ceilings from their signed keys (`agents.budget.*` in cents, `agents.max_gb_scanned_day`), over the
// release defaults.
export function ceilingsFromPolicy(
  defaults: AgentCeilings,
  keys: {
    "agents.budget.day_usd"?: number;
    "agents.budget.attack_reserve_usd"?: number;
    "agents.budget.chat_day_usd"?: number;
    "agents.max_gb_scanned_day"?: number;
  },
): AgentCeilings {
  const cents = (v: number | undefined, d: number): number => (v === undefined ? d : v / 100);
  const chat = cents(keys["agents.budget.chat_day_usd"], defaults.normal.chat_day_usd);
  const gb = keys["agents.max_gb_scanned_day"] ?? defaults.normal.day_gb_scanned;
  const scaled = (v: number, k: "chat_day_usd" | "day_gb_scanned", bound: number): number => {
    const n = defaults.normal[k];
    const ratio = n > 0 ? defaults.attack[k] / n : 1;
    return Math.max(v, Math.min(bound, v * ratio));
  };
  return AgentCeilings.parse({
    ...defaults,
    day_usd: cents(keys["agents.budget.day_usd"], defaults.day_usd),
    attack_reserve_usd: cents(keys["agents.budget.attack_reserve_usd"], defaults.attack_reserve_usd),
    normal: { ...defaults.normal, chat_day_usd: chat, day_gb_scanned: gb },
    attack: {
      ...defaults.attack,
      chat_day_usd: scaled(chat, "chat_day_usd", 500),
      day_gb_scanned: scaled(gb, "day_gb_scanned", 50),
    },
  });
}
