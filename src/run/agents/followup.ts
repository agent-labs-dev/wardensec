import { AddendumBuilder, type EvidenceAddendum } from "../../agent/addendum.js";
import type { AgentBudget } from "../../agent/ceilings.js";
import {
  coverPrincipals,
  type FollowupCode,
  type FollowupFilter,
  type FollowupRequest,
  INSIGHTS_DEADLINE_MS,
  type ReadWindowIso,
  type ResolveContext,
  resolveRead,
} from "../../agent/followup.js";
import type { ToolAnswer } from "../../agent/runtime.js";
import type { FollowUpRead } from "../../agent/turn.js";
import type { EvidenceStore } from "../../intel/store.js";
import { log2Bucket, type ProjectionTable, projectEventModel, projectRecordModel } from "../../llm/project.js";
import { EventRecord, EvidenceRecord } from "../../model/index.js";
import type { ModelVisible } from "../../quarantine/types.js";

// The agents step's follow-up executor, L3.

// What a Logs Insights follow-up holds against the day's gigabytes before it runs; the actual scan replaces it.
export const FOLLOWUP_INSIGHTS_HOLD_GB = 1;
// After the deadline, how long the port has to stop the query and say what it scanned before its cost is unknown.
export const INSIGHTS_STOP_GRACE_MS = 15_000;
// The most rows of each kind one answer shows the model.
export const FOLLOWUP_ROWS_MAX = 50;

export interface FollowupPorts {
  // LookupEvents by one attribute (targeted) or by event names; events come back normalised.
  lookupEvents(
    req: Extract<FollowupRequest, { api: "lookup_events" | "lookup_names" }>,
  ): Promise<{ events: readonly unknown[]; truncated?: boolean }>;
  // A Logs Insights constant over a window, with its deadline.
  insights(
    req: Extract<FollowupRequest, { api: "insights" }>,
    deadlineMs: number,
    signal: AbortSignal,
  ): Promise<{ events?: readonly unknown[]; evidence?: readonly unknown[]; gb_scanned: number }>;
  iamEntity(req: Extract<FollowupRequest, { api: "iam_entity" }>): Promise<{ evidence: readonly unknown[] }>;
  simulate(req: Extract<FollowupRequest, { api: "simulate" }>): Promise<{ evidence: readonly unknown[] }>;
  // The daily uniform sweep's cache.
  sweepCache(filter: FollowupFilter): { evidence: readonly unknown[] };
  // Events the lane stored beyond what the run collected.
  storedEvents(): readonly unknown[];
  // LookupEvents calls left after the reserved family slices.
  lookupSlack(): number;
  // The run's keyed hash of a value (fieldpolicy/hmac.ts): records carry identities as keyed hashes.
  keyed(value: string): string;
  // The sweep's cover principals for this tick, when the sweep is wired.
  sweepCover?(principals: readonly string[]): void;
}

export interface FollowupExecutorInput {
  readonly ports: FollowupPorts;
  readonly budget: AgentBudget;
  readonly store: EvidenceStore;
  readonly table: ProjectionTable;
  readonly resolve: Omit<ResolveContext, "closure">;
  readonly case_id?: string;
  // The Insights deadline and the stop grace after it; the defaults in production, shorter in tests.
  readonly timing?: { readonly deadline_ms: number; readonly stop_grace_ms: number };
}

/** An Insights read that failed: the gigabytes its port reported, or null when the scan is not known. */
class InsightsFailed extends Error {
  constructor(readonly gb: number | null) {
    super("FOLLOWUP_INSIGHTS");
  }
}

const reportedGb = (v: unknown): number | null => {
  const gb = (v as { gb_scanned?: unknown } | null)?.gb_scanned;
  return typeof gb === "number" && Number.isFinite(gb) && gb >= 0 ? gb : null;
};

// True when any string in the record equals one of the needles (a value or its keyed hash). Code-side only.
function mentions(v: unknown, needles: ReadonlySet<string>): boolean {
  if (typeof v === "string") return needles.has(v);
  if (Array.isArray(v)) return v.some((x) => mentions(x, needles));
  if (typeof v === "object" && v !== null) return Object.values(v).some((x) => mentions(x, needles));
  return false;
}

function inWindow(e: EventRecord, w: ReadWindowIso | undefined): boolean {
  if (w === undefined) return true;
  const t = Date.parse(e.time);
  return t >= Date.parse(w.start) && t < Date.parse(w.end);
}

export class FollowupExecutor {
  readonly #builder: AddendumBuilder;
  readonly #refused: Partial<Record<FollowupCode, number>> = {};
  // Set once an Insights query outlived its deadline without saying what it scanned: its spend is unbounded by what was
  // booked, so no further Insights read is admitted this run.
  #insightsCostUnknown = false;

  constructor(private readonly input: FollowupExecutorInput) {
    this.#builder = new AddendumBuilder(input.store);
  }

  private refuse(code: FollowupCode): ToolAnswer {
    this.#refused[code] = (this.#refused[code] ?? 0) + 1;
    return { ok: false };
  }

  refusals(): Partial<Record<FollowupCode, number>> {
    return { ...this.#refused };
  }

  addendum(): EvidenceAddendum {
    return this.#builder.build();
  }

  // This tick's cover principals, handed to the sweep.
  cover(candidates: readonly string[], rng: () => number): string[] {
    const list = coverPrincipals(candidates, rng);
    this.input.ports.sweepCover?.(list);
    return list;
  }

  /** One Insights query under its deadline. */
  private async insights(
    q: Extract<FollowupRequest, { api: "insights" }>,
  ): Promise<{ gb: number; events?: readonly unknown[]; evidence?: readonly unknown[] }> {
    const deadline = this.input.timing?.deadline_ms ?? INSIGHTS_DEADLINE_MS;
    const grace = this.input.timing?.stop_grace_ms ?? INSIGHTS_STOP_GRACE_MS;
    const stop = new AbortController();
    const timers: ReturnType<typeof setTimeout>[] = [];
    type Settled =
      | { kind: "ok"; out: { events?: readonly unknown[]; evidence?: readonly unknown[]; gb_scanned: number } }
      | { kind: "failed"; gb: number | null }
      | { kind: "silent" };
    const answer: Promise<Settled> = this.input.ports.insights(q, deadline, stop.signal).then(
      (out) => ({ kind: "ok", out }),
      (e: unknown) => ({ kind: "failed", gb: reportedGb(e) }),
    );
    const silent = new Promise<Settled>((resolve) => {
      timers.push(setTimeout(() => stop.abort(), deadline));
      timers.push(setTimeout(() => resolve({ kind: "silent" }), deadline + grace));
    });
    const s = await Promise.race([answer, silent]).finally(() => {
      for (const t of timers) clearTimeout(t);
    });
    if (s.kind === "silent") throw new InsightsFailed(null);
    if (s.kind === "failed") throw new InsightsFailed(s.gb === null && stop.signal.aborted ? null : (s.gb ?? 0));
    const gb = reportedGb(s.out);
    if (stop.signal.aborted) throw new InsightsFailed(gb);
    return { gb: gb ?? FOLLOWUP_INSIGHTS_HOLD_GB, events: s.out.events, evidence: s.out.evidence };
  }

  async read(r: FollowUpRead, closure: ReadonlySet<string>): Promise<ToolAnswer> {
    const { ports, budget } = this.input;
    const res = resolveRead(r, { ...this.input.resolve, closure });
    if (!res.ok) return this.refuse(res.code);
    const plan = res.plan;
    const insights = plan.requests.filter((q) => q.api === "insights").length;
    if (insights > 0 && this.#insightsCostUnknown) return this.refuse("FOLLOWUP_BUDGET");
    const lookups = plan.requests.reduce(
      (n, q) => n + (q.api === "lookup_events" ? 1 : q.api === "lookup_names" ? q.names.length : 0),
      0,
    );
    const admit = budget.reserveRead(this.input.case_id ?? "-", insights * FOLLOWUP_INSIGHTS_HOLD_GB);
    if (!admit.ok) return this.refuse("FOLLOWUP_BUDGET");
    if (lookups > 0 && ports.lookupSlack() < lookups) {
      budget.cancel(admit.hold);
      return this.refuse("FOLLOWUP_BUDGET");
    }
    const events: unknown[] = [];
    const evidence: unknown[] = [];
    let gb = 0;
    // (D4): each request stands alone. One that is not wired or is refused (an Insights read without AuditLogReads, an
    // IAM read the account refused) leaves that request unanswered, never the rest of the plan.
    let answered = 0;
    let lookupTruncated = false;
    let insightsFailed = 0;
    let costUnknown = false;
    for (const q of plan.requests) {
      try {
        switch (q.api) {
          case "store": {
            // The store's events, then the stored ones it does not already hold (by tid): one row per event.
            const held = this.input.store.events;
            events.push(...held.values());
            for (const x of ports.storedEvents()) {
              const t = (x as { tid?: unknown } | null)?.tid;
              if (typeof t !== "string" || !held.has(t as never)) events.push(x);
            }
            break;
          }
          case "insights": {
            const out = await this.insights(q);
            gb += out.gb;
            events.push(...(out.events ?? []));
            evidence.push(...(out.evidence ?? []));
            break;
          }
          case "lookup_events":
          case "lookup_names": {
            const page = await ports.lookupEvents(q);
            events.push(...page.events);
            lookupTruncated ||= page.truncated === true;
            break;
          }
          case "iam_entity":
            evidence.push(...(await ports.iamEntity(q)).evidence);
            break;
          case "simulate":
            evidence.push(...(await ports.simulate(q)).evidence);
            break;
          case "sweep_cache":
            evidence.push(...ports.sweepCache(plan.filter).evidence);
            break;
        }
        answered += 1;
      } catch (e) {
        if (e instanceof InsightsFailed) {
          insightsFailed += 1;
          // The scan is not known: the hold stays booked at its worst case and no more Insights reads run.
          if (e.gb === null) {
            this.#insightsCostUnknown = true;
            costUnknown = true;
          } else gb += e.gb;
        }
      }
    }
    if (costUnknown) budget.abandon(admit.hold);
    else budget.reconcileRead(admit.hold, insightsFailed > 0 ? Math.max(gb, insights * FOLLOWUP_INSIGHTS_HOLD_GB) : gb);
    if (answered === 0) return { ok: false };

    // The actor is matched here, in code, on what came back: by value or by the run's keyed hash of it.
    const needles = new Set<string>();
    for (const v of Object.values(plan.filter)) {
      if (typeof v !== "string") continue;
      needles.add(v);
      needles.add(ports.keyed(v));
    }
    const keep = (x: unknown) => needles.size === 0 || mentions(x, needles);
    const evs = events.flatMap((x) => {
      const p = EventRecord.safeParse(x);
      return p.success && inWindow(p.data, plan.window) && keep(p.data) ? [p.data] : [];
    });
    const recs = evidence.flatMap((x) => {
      const p = EvidenceRecord.safeParse(x);
      return p.success && keep(p.data) ? [p.data] : [];
    });
    this.#builder.add({ events: evs, evidence: recs });
    const value: ModelVisible = {
      events: evs.slice(0, FOLLOWUP_ROWS_MAX).map((e) => projectEventModel(e, this.input.table)),
      records: recs.slice(0, FOLLOWUP_ROWS_MAX).map((e) => projectRecordModel(e, this.input.table)),
      total: log2Bucket(evs.length + recs.length),
      truncated: lookupTruncated || evs.length > FOLLOWUP_ROWS_MAX || recs.length > FOLLOWUP_ROWS_MAX,
    };
    return { ok: true, value };
  }
}
