import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { parseUnknown } from "../json/parse.js";
import type { IntelBlock, LlmCall, LlmTier, RunLedgerRecord } from "../model/ledger.js";
import { baseModelId } from "../model/makers.js";
import { IsoDate } from "../model/primitives.js";
import type { LedgerWindow } from "../state/ledger.js";

// Spend cap breaker: per-run and per-UTC-day caps from `usage.cost`; at 80 % of either cap T4 is skipped, at 100 %
// every tier is.

export interface SpendCaps {
  run_cap_usd: number;
  day_cap_usd: number;
  warn_ratio?: number;
  // what the chained ledger says was already spent on this UTC day before this run (deriveDaySpend).
  prior_day?: { day: string; usd: number };
}

export type BreakerState = "closed" | "warn" | "open";

export const DEFAULT_WARN_RATIO = 0.8;

export function utcDayKey(d: Date): string {
  return d.toISOString().slice(0, 10);
}

export class SpendBreaker {
  private readonly runs = new Map<string, number>();
  private readonly days = new Map<string, number>();
  private readonly warn: number;

  constructor(
    private readonly caps: SpendCaps,
    private readonly clock: () => Date = () => new Date(),
  ) {
    if (caps.run_cap_usd <= 0 || caps.day_cap_usd < caps.run_cap_usd) {
      throw new RangeError("spend caps: run cap must be positive and the day cap at least the run cap");
    }
    this.warn = caps.warn_ratio ?? DEFAULT_WARN_RATIO;
    const prior = caps.prior_day;
    if (prior !== undefined) {
      if (!(prior.usd >= 0)) throw new RangeError("prior day spend must be a non-negative number");
      this.days.set(prior.day, prior.usd);
    }
  }

  record(runId: string, usd: number): void {
    if (!(usd >= 0)) throw new RangeError("usd must be a non-negative number");
    this.runs.set(runId, (this.runs.get(runId) ?? 0) + usd);
    const day = utcDayKey(this.clock());
    this.days.set(day, (this.days.get(day) ?? 0) + usd);
    this.prune(day);
  }

  runTotal(runId: string): number {
    return this.runs.get(runId) ?? 0;
  }

  dayTotal(): number {
    return this.days.get(utcDayKey(this.clock())) ?? 0;
  }

  state(runId: string): BreakerState {
    const run = this.runTotal(runId) / this.caps.run_cap_usd;
    const day = this.dayTotal() / this.caps.day_cap_usd;
    const ratio = Math.max(run, day);
    if (ratio >= 1) return "open";
    if (ratio >= this.warn) return "warn";
    return "closed";
  }

  // T4 is the first tier dropped; everything stops at the cap.
  allows(runId: string, tier: LlmTier): boolean {
    const s = this.state(runId);
    if (s === "open") return false;
    if (s === "warn") return tier !== "T4";
    return true;
  }

  // What the run can still afford.
  affords(runId: string, tier: LlmTier, usd: number): boolean {
    if (!(usd >= 0)) throw new RangeError("usd must be a non-negative number");
    if (!this.allows(runId, tier)) return false;
    return this.runTotal(runId) + usd <= this.caps.run_cap_usd && this.dayTotal() + usd <= this.caps.day_cap_usd;
  }

  headroom(runId: string): number {
    return Math.max(0, Math.min(this.caps.run_cap_usd - this.runTotal(runId), this.caps.day_cap_usd - this.dayTotal()));
  }

  private prune(today: string): void {
    for (const day of this.days.keys()) if (day < today) this.days.delete(day);
    if (this.runs.size > 64) {
      const oldest = this.runs.keys().next().value;
      if (oldest !== undefined) this.runs.delete(oldest);
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------
//
// List prices and derived day spend. A call's cost is recomputed from its token counts at that price; the run
// records the larger of that and what the provider stated, so a provider that under-reports cannot move a cap.

export const MODEL_PRICES_FILE = "model-prices.json";
export const MODEL_PRICES_PATH_ENV = "WARDEN_MODEL_PRICES_PATH";

const PricedModelId = z.string().regex(/^[A-Za-z0-9._:/-]{1,128}$/, "expected a model id");
const UsdPerMTok = z.number().min(0).max(1000);

export const ModelPrices = z.strictObject({
  v: z.literal(1),
  currency: z.literal("USD"),
  per_tokens: z.literal(1_000_000),
  models: z.record(PricedModelId, z.strictObject({ as_of: IsoDate, input: UsdPerMTok, output: UsdPerMTok })),
});
export type ModelPrices = z.infer<typeof ModelPrices>;

export function parseModelPrices(text: string): ModelPrices {
  return ModelPrices.parse(parseUnknown(text));
}

export function modelPricesCandidates(env: NodeJS.ProcessEnv = process.env, base: string = import.meta.url): string[] {
  const named = env[MODEL_PRICES_PATH_ENV];
  if (named !== undefined && named !== "") return [named];
  return [
    fileURLToPath(new URL(`../data/${MODEL_PRICES_FILE}`, base)),
    fileURLToPath(new URL(`../../data/${MODEL_PRICES_FILE}`, base)),
  ];
}

let loadedPrices: ModelPrices | null = null;

// The baked price list. Missing or malformed throws; the record then counts stated costs (`intelBlockOf` with null).
export function loadModelPrices(): ModelPrices {
  if (loadedPrices !== null) return loadedPrices;
  const candidates = modelPricesCandidates();
  const path = candidates.find((p) => existsSync(p));
  if (path === undefined)
    throw new Error(`the baked ${MODEL_PRICES_FILE} is missing: looked for ${candidates.join(" and ")}`);
  loadedPrices = parseModelPrices(readFileSync(path, "utf8"));
  return loadedPrices;
}

// Foundation and system-profile ARNs carry the callable model ID. Opaque resource names
// (application profiles, provisioned throughput, imports) cannot identify a price by themselves.
const MODEL_ARN =
  /^arn:aws(?:-[a-z0-9]+)*:bedrock:[a-z0-9-]+:(?:[0-9]{12})?:(?:foundation-model|inference-profile)\/([A-Za-z0-9._:-]+)$/;

// The list cost of one call from its tokens; null when the model has no price row.
export function listCostUsd(
  prices: ModelPrices,
  call: Pick<LlmCall, "model" | "tokens_in" | "tokens_out">,
): number | null {
  // A profile is priced as the model it routes to: its own row if the list has one, else the base model's.
  const id = MODEL_ARN.exec(call.model)?.[1] ?? call.model;
  const lookup = (key: string) => (Object.hasOwn(prices.models, key) ? prices.models[key] : undefined);
  const row = lookup(call.model) ?? lookup(id) ?? lookup(baseModelId(id));
  if (row === undefined) return null;
  return (call.tokens_in * row.input + call.tokens_out * row.output) / prices.per_tokens;
}

// What one call counts toward spend: nothing when it was served from the cache, else the larger of its list cost and
// the stated cost (the stated cost alone for a model with no row, which the build refuses for a pinned id).
export function callCostUsd(prices: ModelPrices | null, call: LlmCall): number {
  if (call.cached) return 0;
  return Math.max(call.usd, prices === null ? 0 : (listCostUsd(prices, call) ?? 0));
}

// The run's intelligence block for its ledger record.
export function intelBlockOf(
  prices: ModelPrices | null,
  model: { calls: readonly LlmCall[]; canary: { hit: number } } | null,
  agents?: { gb: number; chats: readonly { keeper: string; usd: number; turns: number }[] },
): IntelBlock {
  const usd = (model?.calls ?? []).reduce((sum, c) => sum + callCostUsd(prices, c), 0);
  return {
    usd,
    ...(agents === undefined ? {} : { gb: agents.gb, chats: agents.chats.map((c) => ({ ...c })) }),
    canary: { hits: (model?.canary.hit ?? 0) > 0 ? [{ subject: "model", kind: "unclassified" }] : [] },
  };
}

// What a chained record says the run spent: its intel block, or `llm.usd_total` on a record written before it.
export function recordUsd(record: RunLedgerRecord): number {
  return record.intel?.usd ?? record.llm.usd_total;
}

/** One keeper's chat use on a day. */
export interface ChatDay {
  readonly usd: number;
  readonly turns: number;
}

/**
 * What the chained ledger says was used on this UTC day before this run: model dollars, the agents' follow-up GB
 * scanned, and each keeper's chat dollars and turns (every per-day ceiling holds across runs, not per run).
 */
export type DaySpend =
  | {
      ok: true;
      day: string;
      usd: number;
      gb: number;
      chats: ReadonlyMap<string, ChatDay>;
      // what custom-only cases' agent work spent today (the customer slice); absent in older ledgers.
      custom_usd?: number;
      // what the vulnerability investigations spent today; absent in older ledgers.
      vuln_usd?: number;
    }
  | { ok: false };

// Today's use before this run, by the time AWS ingested each chained record. An incomplete window is no answer.
export function deriveDaySpend(window: LedgerWindow, awsNowMs: number): DaySpend {
  if (!window.complete) return { ok: false };
  const day = utcDayKey(new Date(awsNowMs));
  let usd = 0;
  let gb = 0;
  let custom = 0;
  let vuln = 0;
  const chats = new Map<string, ChatDay>();
  for (const c of window.records) {
    if (utcDayKey(new Date(c.ingested_at)) !== day) continue;
    usd += recordUsd(c.record);
    gb += c.record.intel?.gb ?? 0;
    custom += c.record.intel?.custom_usd ?? 0;
    vuln += c.record.intel?.vuln_usd ?? 0;
    for (const k of c.record.intel?.chats ?? []) {
      const t = chats.get(k.keeper) ?? { usd: 0, turns: 0 };
      chats.set(k.keeper, { usd: t.usd + k.usd, turns: t.turns + k.turns });
    }
  }
  return {
    ok: true,
    day,
    usd,
    gb,
    chats,
    ...(custom > 0 ? { custom_usd: custom } : {}),
    ...(vuln > 0 ? { vuln_usd: vuln } : {}),
  };
}

// The start of the UTC day `awsNowMs` falls in: the earliest ingestion a day-spend window needs.
export function dayStartMs(awsNowMs: number): number {
  return Date.parse(`${utcDayKey(new Date(awsNowMs))}T00:00:00.000Z`);
}
