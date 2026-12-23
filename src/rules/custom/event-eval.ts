// One customer event rule against one event record: the semantics of `count` and `first_time` in one place, so the lane
// (src/lane/custom.ts) and the preview (preview.ts) answer the same on the same events.

import type { BehavioralAggregates } from "../../model/aggregates.js";
import type { EventRecord } from "../../model/event.js";
import type { EvidenceRecord } from "../../model/evidence.js";
import type { Sev } from "../../model/index.js";
import type { ReadCalls } from "../../model/read-calls.js";
import { principalHash } from "./caller.js";
import type { CustomWindow } from "./count-window.js";
import type { CustomEntry } from "./engine.js";
import {
  type CompiledEventRule,
  CompileError,
  type Counter,
  compileRule,
  evalEventRecord,
  type KeyedHasher,
} from "./eval.js";
import { FIELD_TABLE, FIELDS_SHA256, type FieldTable } from "./fields.js";
import type { Aliases } from "./read.js";
import type { EventMatch } from "./types.js";
import { validateAgainstTable } from "./upgrade.js";
import { isWdcRefusal, validateRule } from "./validate.js";

export type BaselineAnswer = "seen" | "new" | "unknown";
export type FirstTimeDimension = NonNullable<EventMatch["first_time"]>["dimension"];

/** What the full sweep knows: has this principal (keyed) been seen with this value before? */
export interface FirstTimeBaselines {
  read(dimension: FirstTimeDimension, principalH: string, value: string, sessionH?: string): BaselineAnswer;
}

/** The behavioural aggregates read as baselines; `unknown` while fewer than `minDays` days are held. */
export function baselinesFromAggregates(
  aggregates: Pick<BehavioralAggregates, "daily"> | null,
  minDays = 7,
): FirstTimeBaselines {
  const days = aggregates === null ? [] : Object.values(aggregates.daily);
  return {
    read(dimension, principalH, value, sessionH) {
      if (days.length < minDays) return "unknown";
      const key = `${principalH}|${value}`;
      // Older days have only the session hash. They can still establish use by that session.
      const legacy = sessionH && sessionH !== principalH ? `${sessionH}|${value}` : undefined;
      for (const d of days) {
        const counter =
          dimension === "principal_event"
            ? d.principal_event
            : dimension === "principal_regions"
              ? d.principal_regions
              : d.principal_net;
        if ((counter[key] ?? 0) > 0 || (legacy !== undefined && (counter[legacy] ?? 0) > 0)) return "seen";
      }
      return "new";
    },
  };
}

export function groupOf(per: NonNullable<EventMatch["count"]>["per"], r: EventRecord): string | undefined {
  switch (per) {
    case "principal":
      return principalHash(r);
    case "session":
      return r.principal.access_key_h ?? r.principal.arn_h;
    case "source_net":
      return r.src.net_h;
    case "account":
      return r.account;
  }
}

export function valueFor(dim: FirstTimeDimension, r: EventRecord): string | undefined {
  switch (dim) {
    case "principal_event":
      return r.event_name;
    case "principal_regions":
      return r.region;
    case "principal_net":
      return r.src.net_h;
  }
}

/** A validated, compiled event rule. */
export interface EventRuleCore {
  readonly id: string;
  readonly version: number;
  readonly severity: Sev;
  readonly enabled_by: string;
  readonly compiled: CompiledEventRule;
  readonly count: EventMatch["count"];
  readonly first: EventMatch["first_time"];
  readonly needsPrincipal: boolean;
}

export type CompiledEntry =
  | { readonly kind: "event"; readonly rule: EventRuleCore }
  | { readonly kind: "asset" }
  | { readonly kind: "refused"; readonly rule_id: string; readonly code: "CUSTOM_RULE_INVALID" | "CUSTOM_RULE_STALE" };

export interface CompileOptions {
  readonly aliases?: Aliases;
  readonly keyed: KeyedHasher;
  readonly table?: FieldTable;
  readonly fields_sha256?: string;
  readonly read_calls_on?: ReadCalls;
}

const RULE_ID = /^CR-[0-9]{3}$/;

/** An entry as the scanner would take it: validated against this release's table, severity matching, compiled. */
export function compileCustomEntry(entry: CustomEntry, o: CompileOptions): CompiledEntry {
  const table = o.table ?? FIELD_TABLE;
  const idRaw = (entry.body as { id?: unknown } | null)?.id;
  const fallback = typeof idRaw === "string" && RULE_ID.test(idRaw) ? idRaw : "CR-unknown";
  const opts = {
    table,
    fields_sha256: o.fields_sha256 ?? FIELDS_SHA256,
    pack: false,
    read_calls_on: o.read_calls_on ?? false,
  };
  let v = validateRule(entry.body, opts);
  if (isWdcRefusal(v) && v.code === "WDC_FIELDS_STALE") {
    const again = validateAgainstTable(entry.body, table, false, o.read_calls_on ?? false);
    if (isWdcRefusal(again)) {
      const isEvent = (entry.body as { match?: { over?: unknown } } | null)?.match?.over === "event";
      return isEvent ? { kind: "refused", rule_id: fallback, code: "CUSTOM_RULE_STALE" } : { kind: "asset" };
    }
    v = again;
  }
  if (isWdcRefusal(v) || v.rule.severity !== entry.severity) {
    return { kind: "refused", rule_id: fallback, code: "CUSTOM_RULE_INVALID" };
  }
  const rule = v.rule;
  const m = rule.match;
  if (m.over !== "event") return { kind: "asset" };
  try {
    return {
      kind: "event",
      rule: {
        id: rule.id,
        version: rule.version,
        severity: rule.severity as Sev,
        enabled_by: entry.enabled_by,
        compiled: compileRule(rule, table, { keyed: o.keyed, aliases: o.aliases }) as CompiledEventRule,
        count: m.count,
        first: m.first_time,
        needsPrincipal: m.principal !== undefined,
      },
    };
  } catch (e) {
    if (!(e instanceof CompileError)) throw e;
    return { kind: "refused", rule_id: rule.id, code: "CUSTOM_RULE_INVALID" };
  }
}

export interface EventEvalPorts {
  readonly window: CustomWindow;
  readonly keyed: KeyedHasher;
  readonly baselines?: FirstTimeBaselines;
  readonly principalOf?: (r: EventRecord) => EvidenceRecord | undefined;
}

/**
 * `hit` when the rule fires on this event; null when it does not; `full` when its window refused a new group; and
 * `baseline` or `principal` when an input it needs was not there (the rule is UNOBSERVED, never false).
 */
export function evalEventRule(
  r: EventRuleCore,
  rec: EventRecord,
  ports: EventEvalPorts,
): "hit" | "full" | "baseline" | "principal" | null {
  let principal: EvidenceRecord | undefined;
  if (r.needsPrincipal) {
    principal = ports.principalOf?.(rec);
    if (principal === undefined) return "principal";
  }
  const counter: Counter = { visits: 0 };
  if (!evalEventRecord(r.compiled, rec, principal, counter)) return null;
  const at = Date.parse(rec.time);
  if (r.count !== undefined) {
    const g = groupOf(r.count.per, rec);
    if (g === undefined) return null;
    const n = ports.window.count(r.id, g, at, r.count.within_minutes, r.count.at_least);
    if (n === "full") return "full";
    // Fires on the event that brings the group to the threshold, once per run of events inside the window.
    if (n === null || n < r.count.at_least) return null;
  }
  if (r.first !== undefined) {
    if (ports.baselines === undefined) return "baseline";
    const value = valueFor(r.first.dimension, rec);
    if (value === undefined) return null;
    const principal = principalHash(rec);
    const known = ports.baselines.read(r.first.dimension, principal, value, rec.principal.arn_h);
    if (known === "unknown") return "baseline";
    if (known === "seen") return null;
    const mark = ports.window.markOnce(r.id, ports.keyed(`${r.id}|${r.first.dimension}|${principal}|${value}`), at);
    if (mark === "full") return "full";
    if (mark !== true) return null;
  }
  return "hit";
}
