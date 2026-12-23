import { type EventRecord, type Finding, fingerprintFor, ruleMajor, type Tid } from "../../model/index.js";
import {
  INTENT_ID_NAME,
  INTENT_ID_RULE,
  INTENT_ID_SESSION,
  INTENT_ID_WINDOW_MS,
  intentPrincipal,
} from "../../model/intent-id.js";
import { citeEvent, lastCallOf, makeFinding } from "../build.js";
import { byTime } from "../shared/windows.js";
import type { Rule } from "../types.js";

const TITLE = "Numbered intent marker in a CloudTrail name";
const VERSION = "1.0";
const MAX_CITED = 25;
const FIELDS = ["time", "principal.arn_h", "principal.session_issuer_h"] as const;

interface Mark {
  event: EventRecord;
  id: number;
}

const MARKER_FIELDS = [INTENT_ID_NAME, INTENT_ID_SESSION] as const;
type MarkerField = (typeof MARKER_FIELDS)[number];

function markerId(e: EventRecord, field: MarkerField): number | undefined {
  const id = e.request[field];
  return typeof id === "number" && Number.isSafeInteger(id) && id >= 0 ? id : undefined;
}

interface Chain {
  readonly start: number;
  readonly events: readonly EventRecord[];
}

interface Witness {
  readonly field: MarkerField;
  readonly events: readonly EventRecord[];
}

class PrefixChains {
  private readonly nodes: (Chain | undefined)[];

  constructor(size: number) {
    this.nodes = new Array(size + 1);
  }

  below(rank: number): Chain | undefined {
    let best: Chain | undefined;
    for (let i = rank - 1; i > 0; i -= i & -i) {
      const chain = this.nodes[i];
      if (chain !== undefined && (best === undefined || chain.start > best.start)) best = chain;
    }
    return best;
  }

  add(rank: number, chain: Chain): void {
    for (let i = rank; i < this.nodes.length; i += i & -i) {
      const old = this.nodes[i];
      if (old === undefined || chain.start > old.start) this.nodes[i] = chain;
    }
  }
}

function scanSeries(marks: readonly Mark[], field: MarkerField, rising: Map<Tid, Witness>): void {
  const ids = [...new Set(marks.map((m) => m.id))].sort((a, b) => a - b);
  if (ids.length < 3) return;
  const ranks = new Map(ids.map((id, i) => [id, i + 1]));
  const singles = new PrefixChains(ids.length);
  const pairs = new PrefixChains(ids.length);
  for (let i = 0; i < marks.length; ) {
    const timestamp = marks[i]?.event.time as string;
    const at = Date.parse(timestamp);
    const pending: { rank: number; single: Chain; pair?: Chain }[] = [];
    // Query before adding this second's calls. CloudTrail gives no order within one event time.
    while (marks[i]?.event.time === timestamp) {
      const { id, event } = marks[i] as Mark;
      i++;
      const rank = ranks.get(id) as number;
      const pair = pairs.below(rank);
      if (pair !== undefined && at - pair.start <= INTENT_ID_WINDOW_MS) {
        const events = [...pair.events, event];
        for (const member of events) rising.set(member.tid, { field, events });
      }
      const single = singles.below(rank);
      pending.push({
        rank,
        single: { start: at, events: [event] },
        ...(single === undefined ? {} : { pair: { start: single.start, events: [...single.events, event] } }),
      });
    }
    for (const { rank, single, pair } of pending) {
      singles.add(rank, single);
      if (pair !== undefined) pairs.add(rank, pair);
    }
  }
}

function risingEvents(events: readonly EventRecord[]): ReadonlyMap<Tid, Witness> {
  const groups = new Map<string, EventRecord[]>();
  for (const event of events) {
    if (event.principal.type === "Unknown" || event.principal.type === "AWSService") continue;
    const key = intentPrincipal(event);
    const group = groups.get(key) ?? [];
    group.push(event);
    groups.set(key, group);
  }
  const rising = new Map<Tid, Witness>();
  for (const group of groups.values()) {
    for (const field of MARKER_FIELDS) {
      const marks = group.flatMap((event) => {
        const id = markerId(event, field);
        return id === undefined ? [] : [{ event, id }];
      });
      scanSeries(marks, field, rising);
    }
  }
  return rising;
}

function evidenceOf(group: readonly EventRecord[], witness: Witness | undefined) {
  const proof = witness?.events ?? [];
  const refs = new Set(proof.map((e) => e.tid));
  const recent = group.filter((e) => !refs.has(e.tid)).slice(-(MAX_CITED - proof.length));
  return [
    ...(witness?.events.map((e) => citeEvent(e, [...FIELDS, `request.${witness.field}`])) ?? []),
    ...recent.map((e) =>
      citeEvent(e, [
        ...FIELDS,
        ...MARKER_FIELDS.filter((field) => markerId(e, field) !== undefined).map((field) => `request.${field}`),
      ]),
    ),
  ];
}

const condition = (account: string, principal: string, series: boolean): string[] => [
  account,
  principal,
  series ? "rising" : "single",
];

export const V052: Rule = {
  id: INTENT_ID_RULE,
  version: VERSION,
  title: TITLE,
  pack: "core",
  mode: ["log"],
  band: ["low", "low"],
  sources: ["H13"],
  needs: ["ev:write_sample"],
  checkFact: "check",
  checks: [{ id: "INTENT_MARKER", mode: "log", needs: ["ev:write_sample"], titles: [TITLE] }],
  remediation: "R-18",
  fixtures: {
    positive: ["fixtures/rules/V-052/pos/marked.json"],
    negative: ["fixtures/rules/V-052/neg/ordinary.json"],
    empty: ["fixtures/rules/V-052/empty/unread.json"],
  },
  evaluate(ctx): Finding[] {
    const events = ctx.events
      .filter(
        (e) =>
          MARKER_FIELDS.some((field) => markerId(e, field) !== undefined) &&
          ctx.coverage.needStatus("ev:write_sample", { account: e.account, region: e.region }) === "OK",
      )
      .sort(byTime);
    const rising = risingEvents(events);
    const groups = new Map<string, EventRecord[]>();
    for (const event of events) {
      const key = `${event.account}|${event.principal.arn_h}|${rising.has(event.tid)}`;
      const group = groups.get(key);
      if (group === undefined) groups.set(key, [event]);
      else group.push(event);
    }
    return [...groups.values()].map((group) => {
      const first = group[0] as EventRecord;
      const witness = rising.get((group.at(-1) as EventRecord).tid);
      const series = witness !== undefined;
      return makeFinding(V052, ctx.clock, {
        conditionKeys: condition(first.account, first.principal.arn_h, series),
        mode: "log",
        account: first.account,
        resources: [{ handle: first.principal.handle, type: "AWS::IAM::Principal", asset_class: "identity" }],
        evidence: evidenceOf(group, witness),
        facts: {
          check: "INTENT_MARKER",
          principal_h: first.principal.arn_h,
          events: group.length,
          rising_intent_ids: series,
          ...lastCallOf(group),
        },
        attack: { attck: [], sources: ["H13"] },
        exposure: { internet: false, external_principal: false },
      });
    });
  },
  fingerprint(f) {
    return fingerprintFor(
      INTENT_ID_RULE,
      ruleMajor(VERSION),
      condition(f.account, String(f.facts.principal_h), f.facts.rising_intent_ids === true),
    );
  },
};
