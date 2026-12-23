import { admitValue } from "../../fieldpolicy/finding-value.js";
// The lane's customer event rule hits as board findings.

import { createHash } from "node:crypto";
import type { EventRecord } from "../../model/event.js";
import { tidFor } from "../../model/event.js";
import type { AccountId, Finding, IsoDateTime, RuleId } from "../../model/index.js";
import { findingIdFor } from "../../model/index.js";
import type { LaneCustomHit } from "../../model/lane-custom-hits.js";
import { callAvailable, type ReadCalls } from "../../model/read-calls.js";
import { citeEvent, lastCallOf } from "../build.js";
import type { SelfSignal, UnobservedScope } from "../types.js";
import { customRuleShim } from "./effective.js";
import type { CustomEntry } from "./engine.js";
import { Wdc1Rule } from "./types.js";
import { deriveNeeds } from "./validate.js";

/** The most new findings one lane rule posts in one run, as the sweep's own rules (engine.ts max_new_findings). */
export const CUSTOM_LANE_NEW_FINDINGS = 200;

/** What the sweep read of the lane's hits objects over its window. */
export interface LaneHitsInput {
  readonly stream?: import("./stream-events.js").StreamAnswers;
  readonly hits: readonly LaneCustomHit[];
  /** Hits the lane counted over its per-cycle cap, by rule. */
  readonly noisy: Readonly<Record<string, number>>;
  /** True when a listing or an object could not be read: every event rule is UNOBSERVED for the run. */
  readonly unread: boolean;
}

export interface LaneFindingsInput {
  /** A retained hit cannot vouch for a read family unavailable to this scan. */
  readonly read_calls_on?: ReadCalls;
  readonly lane: LaneHitsInput;
  readonly entries: readonly CustomEntry[];
  readonly events: readonly EventRecord[];
  /** Fingerprints already on the board: they pass the new-findings cap. */
  readonly previous: ReadonlySet<string>;
  readonly now: IsoDateTime;
  readonly hub_account: AccountId;
}

export interface LaneFindingsResult {
  readonly findings: readonly Finding[];
  readonly signals: readonly SelfSignal[];
  readonly unobserved: readonly UnobservedScope[];
  /** Hits whose event the run does not hold, and hits whose rule is not effective as it was. */
  readonly uncited: number;
  readonly unbacked: number;
}

const sha256 = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");

/** The finding's fingerprint: the rule, its version and the event's stable identity. */
export function laneHitFingerprint(rule_id: string, version: number, tid: string, account: string): string {
  return sha256(`${rule_id}|${version}|${tid}|${account}`);
}

interface EventRule {
  readonly rule: Wdc1Rule;
  readonly calls: readonly string[];
  readonly entry: CustomEntry;
}

export function customLaneFindings(input: LaneFindingsInput): LaneFindingsResult {
  const rules = new Map<string, EventRule>();
  for (const entry of input.entries) {
    if (entry.provenance !== "custom") continue;
    const r = Wdc1Rule.safeParse(entry.body);
    if (!r.success || r.data.match.over !== "event" || r.data.severity !== entry.severity) continue;
    if (
      input.read_calls_on !== undefined &&
      r.data.match.calls.some((call) => !callAvailable(call, input.read_calls_on))
    )
      continue;
    rules.set(r.data.id, { rule: r.data, calls: r.data.match.calls, entry });
  }
  const findings: Finding[] = [];
  const signals: SelfSignal[] = [];
  const unobserved: UnobservedScope[] = [];
  const hold = (rule: Wdc1Rule, status: "FAILED" | "PARTIAL"): void => {
    for (const need of deriveNeeds(rule)) unobserved.push({ rule_id: rule.id as RuleId, need, status });
  };
  const stream = input.lane.stream;
  for (const { rule } of rules.values()) {
    if (stream?.rules.has(rule.id)) {
      if (stream.unread.has(rule.id)) hold(rule, "PARTIAL");
    } else if (input.lane.unread) hold(rule, "FAILED");
  }
  const laneHits = input.lane.unread ? [] : input.lane.hits.filter((h) => !stream?.rules.has(h.rule_id));
  const noisy = { ...input.lane.noisy, ...stream?.noisy };
  const byTid = new Map<string, EventRecord | null>();
  for (const e of input.events) {
    const previous = byTid.get(e.tid);
    // Citations have no account component. A reused ID supplies no evidence for either account.
    byTid.set(e.tid, previous === undefined || previous?.account === e.account ? e : null);
  }
  const seen = new Set<string>();
  const fresh = new Map<string, number>();
  const over = new Map<string, number>();
  const uncitedRules = new Set<string>();
  let uncited = 0;
  let unbacked = 0;
  for (const h of [...laneHits, ...(stream?.hits ?? [])]) {
    const er = rules.get(h.rule_id);
    if (
      er === undefined ||
      er.rule.version !== h.rule_version ||
      er.rule.severity !== h.severity ||
      er.entry.enabled_by !== h.enabled_by
    ) {
      unbacked += 1;
      continue;
    }
    const tid = tidFor(h.event_id);

    const shim = customRuleShim(er.rule);
    const region = admitValue(h.region);
    const fp = laneHitFingerprint(h.rule_id, h.rule_version, tid, h.account);
    if (seen.has(fp)) continue;
    seen.add(fp);
    const event = byTid.get(tid);
    if (
      event == null ||
      event.account !== h.account ||
      event.region !== h.region ||
      !er.calls.includes(`${event.event_source}|${event.event_name}`)
    ) {
      uncited += 1;
      uncitedRules.add(h.rule_id);
      continue;
    }
    if (!input.previous.has(fp)) {
      const n = fresh.get(h.rule_id) ?? 0;
      if (n >= CUSTOM_LANE_NEW_FINDINGS) {
        over.set(h.rule_id, (over.get(h.rule_id) ?? 0) + 1);
        continue;
      }
      fresh.set(h.rule_id, n + 1);
    }
    findings.push(
      laneFinding(er, event, fp, input.now, shim, region, stream?.rules.has(h.rule_id) ? "stream" : "lane"),
    );
  }
  for (const id of [...uncitedRules].sort()) {
    const er = rules.get(id);
    if (er !== undefined) hold(er.rule, "PARTIAL");
  }
  const noisyRules = new Set([...over.keys(), ...Object.keys(noisy).filter((k) => rules.has(k))]);
  for (const id of [...noisyRules].sort()) {
    const er = rules.get(id) as EventRule;
    const count = (over.get(id) ?? 0) + (noisy[id] ?? 0);
    signals.push({
      code: "CUSTOM_RULE_NOISY",
      account: input.hub_account,
      subject: id,
      facts: {
        provenance: "custom",
        rule_version: er.rule.version,
        count,
        source: stream?.rules.has(id) ? "stream" : "lane",
      },
    });
  }
  return { findings, signals, unobserved, uncited, unbacked };
}

function laneFinding(
  er: EventRule,
  event: EventRecord,
  fingerprint: string,
  now: IsoDateTime,
  shim: ReturnType<typeof customRuleShim>,
  region: string,
  source: "stream" | "lane",
): Finding {
  const { rule, entry } = er;

  const f: Finding = {
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: rule.id as RuleId,
    rule_version: shim.version,
    title: shim.title,
    mode: "log",
    pack: "core",
    severity: { floor: rule.severity, ceiling: rule.severity, assigned: rule.severity, reasons: [] },
    state: "NEW",
    first_seen: now,
    last_seen: now,
    age_days: 0,
    account: event.account,
    resources: [{ handle: event.principal.handle, type: `principal:${event.principal.type}`, asset_class: "identity" }],
    evidence: [citeEvent(event, [])],
    facts: {
      custom_rule_version: rule.version,
      custom_enabled_by: entry.enabled_by.slice(0, 64),
      principal_h: event.principal.arn_h,
      source,
      ...lastCallOf([event]),
    },
    attack: { attck: [...(rule.techniques ?? [])], sources: [] },
    exposure: { internet: false, external_principal: false },
    remediation_template: shim.remediation,
  } as Finding;
  if (region !== "global") f.region = region;
  return f;
}
