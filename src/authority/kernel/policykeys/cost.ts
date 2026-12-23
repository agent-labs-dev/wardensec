// The cost and load rule: what a raise to a priced key adds to Warden's monthly bill, and the class that bill gives
// it.
//
// A raise that more than doubles the projected monthly cost, or adds more than the dollar line, is access (24 h)
// instead of loud. A raise of a per-account load limit above twice its default is root (24 h), because those limits
// can throttle the customer's own production APIs. A row takes the stricter of its own class and this one, so one
// keeper cannot run up the bill or the API load without a lock and a notice.
//
// The projection prices only what a key changes, at list price, in whole micro-dollars (the kernel has no floats). A
// row sees one key, so every other key is held at the release's default: the projection is a property of the change,
// the same wherever it is computed (the console's form, the fold), never of live state an attacker could shape.
// Fixed infrastructure is left out, which keeps the baseline small and the doubling test strict.
//
// This file imports only sibling kernel files and its own data.

import defaultsFile from "../data/defaults.json" with { type: "json" };
import type { Json } from "../strictjson.js";
import { cls, type RowVerdict } from "./row.js";

/** USD 100 a month, in micro-dollars. */
export const DOLLAR_LINE_MICROS = 100_000_000;

/** List prices, micro-dollars: CloudWatch Logs Insights and Athena scan USD 0.005 per GB, the same in both. */
export const UNIT_PRICES = Object.freeze({
  gb_scanned: 5_000,
  cent: 10_000,
});

const DAYS_PER_MONTH = 30;
const SECONDS_PER_MONTH = DAYS_PER_MONTH * 86_400;

/** The per-account load limits, and the default above twice which a raise is root. */
export const LOAD_LIMITED: readonly string[] = Object.freeze([
  "budget.api_calls_per_account",
  "budget.region_concurrency",
]);

/** Every key the projection prices. */
export const PRICED_KEYS: readonly string[] = Object.freeze([
  "scan.interval_seconds",
  "scan.manual_max_per_day",
  "budget.insights_gb_per_run",
  "sensors.eks_audit_gb_per_run",
  "sensors.flowlogs",
  "agents.budget.day_usd",
  "agents.budget.attack_reserve_usd",
  "agents.budget.chat_day_usd",
  "agents.max_gb_scanned_day",
]);

const DEFAULTS: Readonly<Record<string, Json>> = (defaultsFile as unknown as { keys: Readonly<Record<string, Json>> })
  .keys;

function num(values: Readonly<Record<string, Json>>, key: string): number {
  const v = values[key];
  return typeof v === "number" ? v : 0;
}

function flowlogGb(v: Json | undefined): number {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return 0;
  const on = (v as Readonly<Record<string, Json>>).on === true;
  const gb = (v as Readonly<Record<string, Json>>).max_gb_per_run;
  return on && typeof gb === "number" ? gb : 0;
}

export function monthlyReadMicros(values: Readonly<Record<string, Json>>, gbPerRun: number): number {
  const interval = num(values, "scan.interval_seconds");
  // Scheduled runs, and every manual run the day allows, each reading its whole budget.
  const scheduled = interval > 0 ? Math.floor((gbPerRun * UNIT_PRICES.gb_scanned * SECONDS_PER_MONTH) / interval) : 0;
  const manual = num(values, "scan.manual_max_per_day") * DAYS_PER_MONTH * gbPerRun * UNIT_PRICES.gb_scanned;
  return scheduled + manual;
}

function project(values: Readonly<Record<string, Json>>): number {
  const audit = Math.max(num(values, "budget.insights_gb_per_run"), num(values, "sensors.eks_audit_gb_per_run"));
  // The agents' day caps are spent in full every day; the follow-up scans read their whole day allowance.
  const agentCents =
    num(values, "agents.budget.day_usd") +
    num(values, "agents.budget.attack_reserve_usd") +
    num(values, "agents.budget.chat_day_usd");
  const agents =
    agentCents * DAYS_PER_MONTH * UNIT_PRICES.cent +
    num(values, "agents.max_gb_scanned_day") * DAYS_PER_MONTH * UNIT_PRICES.gb_scanned;
  return monthlyReadMicros(values, audit + flowlogGb(values["sensors.flowlogs"])) + agents;
}

/**
 * Warden's projected monthly cost, in micro-dollars, with `change.key` at `change.value` and every other priced
 * key at the release's default. A key the projection does not price leaves it at the baseline.
 */
export function projectedMonthlyCost(change: { readonly key: string; readonly value: Json }): number {
  if (!PRICED_KEYS.includes(change.key)) return project(DEFAULTS);
  return project({ ...DEFAULTS, [change.key]: change.value });
}

/** The projection at the release's defaults. */
export const BASELINE_MONTHLY_MICROS = project(DEFAULTS);

/**
 * The class the cost and load rule gives a change from `before` to `after` of `key`: root when a load limit rises
 * above twice its default, access when the projection more than doubles or rises past the dollar line, else loud. A
 * change that lowers the projection and every load limit is loud here; the row's own class decides it.
 */
export function costRule(key: string, before: Json, after: Json): RowVerdict {
  if (LOAD_LIMITED.includes(key)) {
    const d = num(DEFAULTS, key);
    if (typeof after === "number" && typeof before === "number" && after > before && after > 2 * d) {
      return cls("root");
    }
  }
  const was = projectedMonthlyCost({ key, value: before });
  const projected = projectedMonthlyCost({ key, value: after });
  if (projected > 2 * was || projected - was > DOLLAR_LINE_MICROS) return cls("access");
  return cls("loud");
}
