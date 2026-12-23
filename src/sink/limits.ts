import { SpendBreaker, utcDayKey } from "../llm/spend.js";
import type { SinkErrorCode } from "./protocol.js";

// Hard per-run caps enforced by the sink: <=max_calls model calls per run_id; spend caps by usage.cost.

export interface ChatLimitsConfig {
  max_calls_per_day: number;
  spend_cap_day_usd: number;
  max_calls_per_actor_day: number;
}

export interface LimitsConfig {
  max_calls_per_run: number;
  spend_cap_run_usd: number;
  spend_cap_day_usd: number;
  // config llm.chat. Absent, the sink answers no chat at all.
  chat?: ChatLimitsConfig;
}

export type LimitCheck = { ok: true } | { ok: false; code: SinkErrorCode };

const RUN_RETENTION = 512;
// Failed authentications tolerated per minute from one failing caller before the sink stops asking the API server on
// its behalf (a pod in the scanner namespace carrying `app: wardensec` must not be able to drive TokenReview load with
// garbage tokens).
export const AUTH_FAILURES_PER_MINUTE = 10;
const MINUTE_MS = 60_000;
// Failing callers remembered at once.
const AUTH_KEY_RETENTION = 256;
// Distinct people counted in one day before the oldest is forgotten.
const ACTOR_RETENTION = 1024;

export class SinkLimits {
  private readonly callsByRun = new Map<string, number>();
  private readonly chatsByDay = new Map<string, number>();
  // `<day> <actor>`: yesterday's entries go when the day turns.
  private readonly chatsByActor = new Map<string, number>();
  private readonly chatSpendByDay = new Map<string, number>();
  // Failure times per failing caller, the caller that failed longest ago first.
  private readonly authFailures = new Map<string, number[]>();
  readonly breaker: SpendBreaker;

  constructor(
    private readonly config: LimitsConfig,
    private readonly clock: () => Date = () => new Date(),
  ) {
    this.breaker = new SpendBreaker(
      { run_cap_usd: config.spend_cap_run_usd, day_cap_usd: config.spend_cap_day_usd },
      clock,
    );
  }

  // Reserve one model call for the run and check the spend breaker for the tier.
  complete(runId: string, tier: "t2" | "t3"): LimitCheck {
    const used = this.callsByRun.get(runId) ?? 0;
    if (used >= this.config.max_calls_per_run) return { ok: false, code: "LLM_CALL_CAP" };
    if (!this.breaker.allows(runId, tier === "t2" ? "T2" : "T3")) return { ok: false, code: "LLM_SPEND_CAP" };
    this.callsByRun.set(runId, used + 1);
    this.prune();
    return { ok: true };
  }

  recordSpend(runId: string, usd: number): void {
    this.breaker.record(runId, usd);
  }

  // Reserve one chat call for one person: the day's spend first, then the day's calls, then the person's share.
  chat(actor: string): LimitCheck {
    const caps = this.config.chat;
    if (caps === undefined) return { ok: false, code: "CHAT_CALL_CAP" };
    const day = utcDayKey(this.clock());
    this.pruneChats(day);
    if ((this.chatSpendByDay.get(day) ?? 0) >= caps.spend_cap_day_usd) return { ok: false, code: "CHAT_SPEND_CAP" };
    const perDay = this.chatsByDay.get(day) ?? 0;
    if (perDay >= caps.max_calls_per_day) return { ok: false, code: "CHAT_CALL_CAP" };
    const key = `${day} ${actor}`;
    const perActor = this.chatsByActor.get(key) ?? 0;
    if (perActor >= caps.max_calls_per_actor_day) return { ok: false, code: "CHAT_ACTOR_CAP" };
    this.chatsByDay.set(day, perDay + 1);
    this.chatsByActor.set(key, perActor + 1);
    while (this.chatsByActor.size > ACTOR_RETENTION) {
      const oldest = this.chatsByActor.keys().next().value;
      if (oldest === undefined) break;
      this.chatsByActor.delete(oldest);
    }
    return { ok: true };
  }

  // Chat spend counts against the chat's own day cap and never the scan's breaker: an afternoon of questions must not
  // cost the next scheduled run its model layer.
  recordChatSpend(usd: number): void {
    if (!(usd >= 0)) throw new RangeError("usd must be a non-negative number");
    const day = utcDayKey(this.clock());
    this.chatSpendByDay.set(day, (this.chatSpendByDay.get(day) ?? 0) + usd);
  }

  chatsToday(actor?: string): number {
    const day = utcDayKey(this.clock());
    return actor === undefined ? (this.chatsByDay.get(day) ?? 0) : (this.chatsByActor.get(`${day} ${actor}`) ?? 0);
  }

  chatSpendToday(): number {
    return this.chatSpendByDay.get(utcDayKey(this.clock())) ?? 0;
  }

  // A failed TokenReview or a refused caller, charged to that caller's budget; the window slides over the last minute.
  recordAuthFailure(key = ""): void {
    const now = this.clock().getTime();
    const recent = this.recentAuthFailures(key, now);
    recent.push(now);
    // Re-inserted, so the first key in the map is always the caller that failed longest ago.
    this.authFailures.delete(key);
    this.authFailures.set(key, recent);
    while (this.authFailures.size > AUTH_KEY_RETENTION) {
      const oldest = this.authFailures.keys().next().value;
      if (oldest === undefined) break;
      this.authFailures.delete(oldest);
    }
  }

  // True once this caller's failure budget for the current minute is spent: refuse before touching the API server.
  authThrottled(key = ""): boolean {
    return this.recentAuthFailures(key, this.clock().getTime()).length >= AUTH_FAILURES_PER_MINUTE;
  }

  callsFor(runId: string): number {
    return this.callsByRun.get(runId) ?? 0;
  }

  private recentAuthFailures(key: string, now: number): number[] {
    const recent = (this.authFailures.get(key) ?? []).filter((t) => now - t < MINUTE_MS);
    if (recent.length === 0) this.authFailures.delete(key);
    else this.authFailures.set(key, recent);
    return recent;
  }

  private prune(): void {
    while (this.callsByRun.size > RUN_RETENTION) {
      const oldest = this.callsByRun.keys().next().value;
      if (oldest === undefined) break;
      this.callsByRun.delete(oldest);
    }
  }

  private pruneChats(today: string): void {
    for (const m of [this.chatsByDay, this.chatSpendByDay]) for (const day of m.keys()) if (day < today) m.delete(day);
    for (const key of this.chatsByActor.keys()) if (key.slice(0, 10) < today) this.chatsByActor.delete(key);
  }
}
