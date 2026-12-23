import type { EventRecord } from "../../model/event.js";
import type { EvidenceRecord } from "../../model/evidence.js";
import { CUSTOM_LANE_HITS_PER_RULE, type LaneCustomHit } from "../../model/lane-custom-hits.js";
import { callKind, type ReadCalls } from "../../model/read-calls.js";
import { indexPrincipal, principalHash } from "./caller.js";
import { GROUP_CPU_MS, MAX_COUNT_EVENT_RULES, MAX_ENABLED_CUSTOM_RULES, RULE_NODE_BUDGET } from "./cost.js";
import { CustomWindow } from "./count-window.js";
import type { CustomEntry } from "./engine.js";
import type { KeyedHasher } from "./eval.js";
import { compileCustomEntry, evalEventRule, type FirstTimeBaselines } from "./event-eval.js";
import { type Aliases, aliasesOf } from "./read.js";
import { Wdc1Rule } from "./types.js";

export interface StreamAnswers {
  readonly rules: Set<string>;
  readonly unread: Set<string>;
  readonly hits: LaneCustomHit[];
  readonly noisy: Record<string, number>;
}

// A management-only lane cannot evaluate an object or signing rule. Evaluate the complete signed
// predicate against the scanner's ordered, deduplicated records, including any other calls it counts.
export function streamAnswers(input: {
  entries: readonly CustomEntry[];
  events: readonly EventRecord[];
  evidence: readonly EvidenceRecord[];
  read_calls_on: ReadCalls;
  baselines: FirstTimeBaselines;
  keyed: KeyedHasher;
  /** Cumulative user and system CPU time in microseconds, supplied by the scanner. */
  cpu_us: () => number;
}): StreamAnswers {
  const out: StreamAnswers = { rules: new Set(), unread: new Set(), hits: [], noisy: {} };
  const window = new CustomWindow();
  const principals = new Map<string, EvidenceRecord>();
  let aliases: Aliases | undefined;
  let ordered: EventRecord[] | undefined;
  const start = input.cpu_us();
  let counted = 0;
  for (const [i, entry] of input.entries.entries()) {
    const parsed = Wdc1Rule.safeParse(entry.body).data;
    if (
      parsed?.match.over !== "event" ||
      !parsed.match.calls.some((c) => {
        const kind = callKind(c);
        return kind === "sign" || kind === "object_data";
      })
    )
      continue;
    const id = parsed.id;
    out.rules.add(id);
    aliases ??= aliasesOf(input.evidence);
    const built = compileCustomEntry(entry, { ...input, aliases });
    if (
      built.kind !== "event" ||
      i >= MAX_ENABLED_CUSTOM_RULES ||
      (built.rule.count && ++counted > MAX_COUNT_EVENT_RULES)
    ) {
      out.unread.add(id);
      continue;
    }
    if (!ordered) {
      ordered = [...input.events].sort((a, b) => a.time.localeCompare(b.time) || a.tid.localeCompare(b.tid));
      for (const r of input.evidence) indexPrincipal(principals, r);
    }
    let seen = 0;
    let hits = 0;
    for (const e of ordered) {
      if ((seen++ & 255) === 0) {
        if (input.cpu_us() - start > GROUP_CPU_MS * 1000 || seen > RULE_NODE_BUDGET) {
          out.unread.add(id);
          break;
        }
      }
      if (!built.rule.compiled.calls.has(`${e.event_source}|${e.event_name}`)) continue;
      const answer = evalEventRule(built.rule, e, {
        window,
        keyed: input.keyed,
        baselines: input.baselines,
        principalOf: (r) => principals.get(principalHash(r)),
      });
      if (answer === null) continue;
      if (answer !== "hit") {
        out.unread.add(id);
        continue;
      }
      if (hits++ >= CUSTOM_LANE_HITS_PER_RULE) {
        out.noisy[id] = (out.noisy[id] ?? 0) + 1;
        continue;
      }
      out.hits.push({
        rule_id: id,
        rule_version: parsed.version,
        severity: parsed.severity,
        enabled_by: entry.enabled_by,
        event_id: e.tid.slice(2),
        account: e.account,
        region: e.region,
      });
    }
  }
  return out;
}
