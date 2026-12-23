// Customer event rules in the lane. A customer event rule (WDC1, `over: "event"`) runs on each admitted event after the
// vendor lane rules have answered, and never takes anything from them:

import type { Json } from "../authority/kernel/strictjson.js";
import type { EventRecord } from "../model/event.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type { Sev } from "../model/index.js";
import type { ReadCalls } from "../model/read-calls.js";
import { type EventContext, normaliseCloudTrailRecord } from "../normalise/events.js";
import { MAX_COUNT_EVENT_RULES, MAX_ENABLED_CUSTOM_RULES } from "../rules/custom/cost.js";
import type { CustomEntry } from "../rules/custom/engine.js";
import type { KeyedHasher } from "../rules/custom/eval.js";
import {
  compileCustomEntry,
  type EventRuleCore,
  evalEventRule,
  type FirstTimeBaselines,
} from "../rules/custom/event-eval.js";
import type { FieldTable } from "../rules/custom/fields.js";
import type { Aliases } from "../rules/custom/read.js";
import { CustomWindow } from "./custom-window.js";
import type { TrailEvent } from "./event.js";
import type { CustomSkipReason } from "./receipt.js";

export {
  type BaselineAnswer,
  baselinesFromAggregates,
  type FirstTimeBaselines,
  type FirstTimeDimension,
} from "../rules/custom/event-eval.js";

/** The lane's per-event time budget, in CPU milliseconds, and the customer rules' share of it. */
export const LANE_EVENT_BUDGET_MS = 50;
export const CUSTOM_CPU_SHARE = 0.2;
export const CUSTOM_EVENT_SHARE_MS = LANE_EVENT_BUDGET_MS * CUSTOM_CPU_SHARE;

export type { CustomSkipReason };

/** Which self code a skip raises; `null` when the reason has no code of its own (the receipt carries it). */
export function codeOfSkip(reason: CustomSkipReason): "CUSTOM_RULE_BUDGET" | "CUSTOM_WINDOW_FULL" | null {
  switch (reason) {
    case "cpu_share":
    case "count_rules":
    case "rule_count":
      return "CUSTOM_RULE_BUDGET";
    case "window_full":
      return "CUSTOM_WINDOW_FULL";
    default:
      return null;
  }
}

export interface CustomHit {
  readonly rule_id: string;
  readonly rule_version: number;
  readonly severity: Sev;
  readonly enabled_by: string;
  readonly eventId: string;
  readonly account: string;
  readonly region: string;
}

export interface CustomRefused {
  readonly rule_id: string;
  readonly code: "CUSTOM_RULE_INVALID" | "CUSTOM_RULE_STALE";
}

export interface CustomCycleReport {
  readonly hits_by_rule: Readonly<Record<string, number>>;
  readonly unobserved: Readonly<Record<string, CustomSkipReason>>;
}

export interface CustomLaneDeps {
  readonly aliases?: Aliases;
  /** The effective customer rules (the signed records' bodies); asset rules are the scanner's and are ignored here. */
  readonly entries: readonly CustomEntry[];
  readonly keyed: KeyedHasher;
  /** The event as the scanner normalises it, or null when it cannot be. */
  readonly normalise: (e: TrailEvent) => EventRecord | null;
  readonly baselines?: FirstTimeBaselines;
  /** The calling identity's record (a role or user) when the lane has one; absent, a principal predicate is UNOBSERVED. */
  readonly principalOf?: (r: EventRecord) => EvidenceRecord | undefined;
  readonly window?: CustomWindow;
  readonly table?: FieldTable;
  readonly fields_sha256?: string;
  readonly read_calls_on?: ReadCalls;
  /** A CPU clock in milliseconds; defaults to this process's user and system time. */
  readonly cpu_ms?: () => number;
  /** The customer rules' share of one event, in CPU milliseconds. */
  readonly share_ms?: number;
}

type CycleInputs = Pick<CustomLaneDeps, "normalise" | "baselines" | "principalOf" | "keyed">;

interface Live {
  readonly core: EventRuleCore;
  disabled: CustomSkipReason | null;
}

function defaultCpu(): number {
  const u = process.cpuUsage();
  return (u.user + u.system) / 1000;
}

export class CustomLane {
  readonly window: CustomWindow;
  /** Rules the scanner would refuse, or that this release's field table does not read: they do not run. */
  readonly refused: readonly CustomRefused[];
  private readonly live: Live[] = [];
  private readonly cpu: () => number;
  private readonly share: number;
  private hits = new Map<string, number>();
  private unobserved = new Map<string, CustomSkipReason>();
  private cycle = 0;

  private inputs: CycleInputs;

  constructor(deps: CustomLaneDeps) {
    this.inputs = deps;
    this.window = deps.window ?? new CustomWindow();
    this.cpu = deps.cpu_ms ?? defaultCpu;
    this.share = deps.share_ms ?? CUSTOM_EVENT_SHARE_MS;
    const refused: CustomRefused[] = [];
    let counted = 0;
    for (const [i, entry] of deps.entries.entries()) {
      const c = compileCustomEntry(entry, {
        aliases: deps.aliases,
        keyed: deps.keyed,
        ...(deps.table === undefined ? {} : { table: deps.table }),
        ...(deps.fields_sha256 === undefined ? {} : { fields_sha256: deps.fields_sha256 }),
        ...(deps.read_calls_on === undefined ? {} : { read_calls_on: deps.read_calls_on }),
      });
      if (c.kind === "refused") refused.push({ rule_id: c.rule_id, code: c.code });
      if (c.kind !== "event") continue;
      if (c.rule.count !== undefined) counted++;
      // The rule-count caps: over them a rule never runs, and says so.
      const over: CustomSkipReason | null =
        i >= MAX_ENABLED_CUSTOM_RULES
          ? "rule_count"
          : c.rule.count !== undefined && counted > MAX_COUNT_EVENT_RULES
            ? "count_rules"
            : null;
      this.live.push({ core: c.rule, disabled: over });
      if (over !== null) this.unobserved.set(c.rule.id, over);
    }
    this.refused = refused;
    this.live.sort((a, b) => (a.core.id < b.core.id ? -1 : a.core.id > b.core.id ? 1 : 0));
  }

  get ruleCount(): number {
    return this.live.length;
  }

  versions(): Map<string, number> {
    return new Map(
      this.live
        .filter((r) => r.disabled !== "rule_count" && r.disabled !== "count_rules")
        .map(({ core }) => [core.id, core.version]),
    );
  }

  /** A new cycle: rules skipped for the last one run again, and the order of service moves on. */
  startCycle(inputs?: CycleInputs): void {
    if (inputs) this.inputs = inputs;
    this.cycle++;
    this.window.startCycle();
    for (const r of this.live) {
      if (r.disabled !== "rule_count" && r.disabled !== "count_rules") r.disabled = null;
    }
    this.hits = new Map();
    // Skips that are standing (caps) are reported again every cycle; the cycle's own are gathered afresh.
    this.unobserved = new Map(
      this.live.filter((r) => r.disabled !== null).map((r) => [r.core.id, r.disabled as CustomSkipReason]),
    );
  }

  private skip(r: Live, reason: CustomSkipReason, standing = false): void {
    if (standing) r.disabled = reason;
    if (!this.unobserved.has(r.core.id)) this.unobserved.set(r.core.id, reason);
  }

  private inOrder(): readonly Live[] {
    const n = this.live.length;
    if (n === 0) return this.live;
    const from = this.cycle % n;
    return from === 0 ? this.live : [...this.live.slice(from), ...this.live.slice(0, from)];
  }

  /** The customer rules' answers on one admitted event. Never throws: a rule that fails is skipped for the cycle. */
  evaluate(e: TrailEvent, unobserved?: (rule: string) => void): readonly CustomHit[] {
    const call = `${e.eventSource}|${e.eventName}`;
    const out: CustomHit[] = [];
    const t0 = this.cpu();
    let rec: EventRecord | null | undefined;
    const ports = {
      window: this.window,
      keyed: this.inputs.keyed,
      ...(this.inputs.baselines === undefined ? {} : { baselines: this.inputs.baselines }),
      ...(this.inputs.principalOf === undefined ? {} : { principalOf: this.inputs.principalOf }),
    };
    for (const r of this.inOrder()) {
      const core = r.core;
      if (!core.compiled.calls.has(call)) continue;
      if (r.disabled !== null) {
        unobserved?.(core.id);
        continue;
      }
      const skip = (reason: CustomSkipReason, standing = false): void => {
        this.skip(r, reason, standing);
        unobserved?.(core.id);
      };
      if (this.window.isFull(core.id)) {
        skip("window_full", true);
        continue;
      }
      if (this.cpu() - t0 >= this.share) {
        skip("cpu_share", true);
        continue;
      }
      try {
        if (rec === undefined) rec = this.inputs.normalise(e);
        if (rec === null) {
          skip("normalise");
          continue;
        }
        const answer = evalEventRule(core, rec, ports);
        if (this.cpu() - t0 > this.share) {
          // Over its share: whatever it computed is dropped whole, and the rule waits for the next cycle.
          skip("cpu_share", true);
          continue;
        }
        if (answer === "full") {
          skip("window_full", true);
          continue;
        }
        if (answer === "baseline" || answer === "principal") {
          skip(answer);
          continue;
        }
        if (answer === "hit") {
          out.push({
            rule_id: core.id,
            rule_version: core.version,
            severity: core.severity,
            enabled_by: core.enabled_by,
            eventId: e.eventId,
            account: e.account,
            region: e.region,
          });
          this.hits.set(core.id, (this.hits.get(core.id) ?? 0) + 1);
        }
      } catch {
        skip("normalise", true);
      }
    }
    return out;
  }

  /** The cycle's facts for the receipt and the log: hits by rule, and every rule that was UNOBSERVED and why. */
  endCycle(now: number): CustomCycleReport {
    this.window.prune(now);
    const unobserved: Record<string, CustomSkipReason> = {};
    for (const id of this.window.fullRules()) unobserved[id] = "window_full";
    for (const [id, reason] of [...this.unobserved].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      if (unobserved[id] === undefined) unobserved[id] = reason;
    }
    const hits: Record<string, number> = {};
    for (const id of [...this.hits.keys()].sort()) hits[id] = this.hits.get(id) ?? 0;
    return { hits_by_rule: hits, unobserved };
  }
}

/** The scanner's own normaliser over a lane event's envelope detail (the hand-off reads events the same way). */
export function trailNormaliser(ectx: EventContext): (e: TrailEvent) => EventRecord | null {
  return (e) => {
    const detail = e.record.structure("detail") as Json | undefined;
    if (detail === undefined) return null;
    const r = normaliseCloudTrailRecord(detail, ectx);
    return r.ok ? r.record : null;
  };
}
