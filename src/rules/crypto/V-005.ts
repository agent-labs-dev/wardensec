import { baselinePrincipal, roleHistory } from "../../diff/aggregates.js";
import type {
  AccountId,
  BehavioralAggregates,
  EventRecord,
  Facts,
  FieldPath,
  Finding,
  KeyedHash,
  SourceRef,
} from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { citeEvent, lastCallOf, makeFinding } from "../build.js";
import { gateChecks } from "../checks.js";
import { isVerifiedTrue, unknown } from "../facts/index.js";
import { historyKey } from "../facts/scope.js";
import { requestTitles } from "../shared/request-titles.js";
import { byTime, densestHour, outcomeHour } from "../shared/windows.js";
import type { CheckDecl, Rule, RuleCtx, RuleNeed } from "../types.js";

// V-005 KMS Sign behaviour (row V-005; the crypto-signing pack; aws).
const RULE_ID = "V-005";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws CS-03"];
export const WARM_DAYS = 7;
export const VOLUME_FLOOR = 20;
export const VOLUME_SIGMAS = 3;
export const SPLIT_MIN_PRINCIPALS = 3;
export const SPLIT_MIN_EACH = 5;
export const SPLIT_EVENNESS = 2;
export const REFUSED_PER_HOUR = 20;
export const ENUM_KEYS = 10;
const MAX_CITATIONS = 25;
const SIGN_SOURCE = "kms.amazonaws.com";

export const TITLES = {
  SIGN_PAIR_NEW: "Signing key used by a principal that never signed with it",
  SIGN_VOLUME_SPIKE: "Signing volume far above the principal's usual",
  SIGN_SPLIT: "Signing key used in an even split across several principals",
  SIGN_REFUSED_BURST: "Signing, encryption or decryption refused in volume",
  KEY_ENUMERATION: "Public keys read across many keys in an hour",
} as const;
export type Code = keyof typeof TITLES;
export const CODES = Object.keys(TITLES) as Code[];

const NAMES: Readonly<Record<Code, readonly string[]>> = {
  SIGN_PAIR_NEW: ["Sign"],
  SIGN_VOLUME_SPIKE: ["Sign"],
  SIGN_SPLIT: ["Sign"],
  SIGN_REFUSED_BURST: ["Sign", "Decrypt", "Encrypt"],
  KEY_ENUMERATION: ["GetPublicKey"],
};
const LOG_CODES: ReadonlySet<Code> = new Set(["SIGN_REFUSED_BURST", "KEY_ENUMERATION"]);
const needsOf = (code: Code): RuleNeed[] => NAMES[code].map((n) => `ev:sign/${n}` as RuleNeed);

export const CHECKS: readonly CheckDecl[] = CODES.map((code) => ({
  id: code,
  mode: LOG_CODES.has(code) ? "log" : "behavioral",
  needs: needsOf(code),
  titles: [TITLES[code]],
}));
const WATCH = [...new Set(CODES.flatMap((c) => NAMES[c]))];
const FIELDS: FieldPath[] = [
  "event_name",
  "error_code",
  "principal.arn_h",
  "principal.type",
  "principal.in_org",
  "src.ip_class",
];

function judged(e: EventRecord): boolean {
  return (
    e.event_source === SIGN_SOURCE &&
    e.principal.type !== "AWSService" &&
    e.principal.slr !== true &&
    e.invoked_by === undefined
  );
}
const keyOf = (e: EventRecord): KeyedHash | undefined => e.resources.find((r) => /KMS::Key$/.test(r.type))?.arn_h;

// ---- the baseline ----

export interface Baseline {
  // Retained days before today on which the sign family drained in the account.
  days: number;
  // key_h|principal_h pairs that signed on those days.
  pairs: ReadonlySet<string>;
  // principal_h → its Sign count on each of those days (zero when it did not sign that day).
  daily: ReadonlyMap<KeyedHash, readonly number[]>;
  dates: readonly string[];
}

export function baselineOf(
  aggregates: BehavioralAggregates | null,
  now: string,
  account: AccountId,
  region: string,
): Baseline {
  const today = now.slice(0, 10);
  const pairs = new Set<string>();
  const counts: Map<KeyedHash, number>[] = [];
  const dates: string[] = [];
  for (const [day, agg] of Object.entries(aggregates?.daily ?? {})) {
    if (day >= today) continue;
    if (agg.drained[`${historyKey(RULE_ID, account, region, "maturity")}|sign`] !== 1) continue;
    if (Object.keys(agg.key_signer).some((entry) => !entry.includes(":"))) continue;
    const signs = new Map<KeyedHash, number>();
    for (const [entry, count] of Object.entries(agg.key_signer)) {
      const [pair, source, location] = entry.split(":");
      if (!pair || source !== account || location !== region || count <= 0) continue;
      pairs.add(pair);
      const signer = pair.slice(pair.indexOf("|") + 1);
      signs.set(signer, (signs.get(signer) ?? 0) + count);
    }
    counts.push(signs);
    dates.push(day);
  }
  const daily = new Map<KeyedHash, number[]>();
  for (const p of new Set(counts.flatMap((m) => [...m.keys()])))
    daily.set(
      p,
      counts.map((m) => m.get(p) ?? 0),
    );
  return { days: counts.length, pairs, daily, dates };
}

export function volumeBar(counts: readonly number[]): number {
  const mean = counts.reduce((a, b) => a + b, 0) / counts.length;
  const variance = counts.reduce((a, b) => a + (b - mean) ** 2, 0) / counts.length;
  return Math.max(VOLUME_FLOOR, mean + VOLUME_SIGMAS * Math.sqrt(variance));
}

function combinedVolume(bases: readonly Baseline[], principal: KeyedHash): number[] {
  const totals = new Map<string, number>();
  for (const base of bases) {
    const counts = base.daily.get(principal);
    for (const [i, day] of base.dates.entries()) totals.set(day, (totals.get(day) ?? 0) + (counts?.[i] ?? 0));
  }
  return [...totals.values()];
}

// ---- findings ----

interface Group {
  code: Code;
  account: AccountId;
  // The principal, or for SIGN_SPLIT the key, the finding is about.
  subject: KeyedHash;
  events: EventRecord[];
  extra: Facts;
  crossRegion?: boolean;
}

function conditionKeys(code: string, subject: string, account: string, region?: string): string[] {
  return [code, `s:${subject}`, `acct:${account}`, ...(region === undefined ? [] : [region])];
}

function finding(rule: Rule, ctx: RuleCtx, g: Group, base: Baseline): Finding {
  const head = g.events[0] as EventRecord;
  const behavioral = !LOG_CODES.has(g.code);
  const baselineDaysFacts = [...new Set(g.events.map((e) => e.region))].map((region) =>
    ctx.facts.use.behavioralBaselineDays(g.account, region, "sign"),
  );
  const learning = behavioral && base.days < WARM_DAYS;
  const byKey = g.code === "SIGN_SPLIT";
  const keyRes = head.resources.find((r) => /KMS::Key$/.test(r.type));
  const judgedOn =
    g.code === "SIGN_REFUSED_BURST"
      ? g.events
      : g.events.filter((e) => isVerifiedTrue(ctx.facts.use.eventSucceeded(e)));
  const outsideFact = ctx.facts.reach.callerOutsideOrgAny(g.events);
  const rootFact = ctx.facts.reach.callerRootAny(g.events);
  const escalatesFact = ctx.facts.reach.callerEscalates(judgedOn);
  const fundsFacts = judgedOn.map((e) => ctx.facts.reach.isFundsKey(keyOf(e), e.account, e.region));
  const fundsFact =
    fundsFacts.find((f) => isVerifiedTrue(f)) ??
    fundsFacts.find((f) => f.status === "unknown") ??
    fundsFacts[0] ??
    unknown("reach", "is_funds_key", "no_events", { source: "kms.key", kind: "none", observed_at: null });
  const isFunds = isVerifiedTrue(fundsFact);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: "high",
    ceiling: "critical",
    band: rule.band,
    escalate: [
      { when: fundsFact, to: "critical" },
      { when: escalatesFact, to: "critical" },
    ],
    externalPrincipal: ctx.facts.reach.callerOutsideOrgAny(judgedOn),
    basis: [rootFact, ...baselineDaysFacts],
  });
  const facts: Facts = {
    code: g.code,
    ...(byKey ? { key_h: g.subject } : { principal_h: g.subject, principal_type: head.principal.type }),
    calls: g.events.length,
    ...lastCallOf(g.events),
    denied: g.events.filter((e) => e.error_code !== undefined).length,
    outside_org: isVerifiedTrue(outsideFact),
    by_root: isVerifiedTrue(rootFact),
    funds_key: isFunds,
    ...g.extra,
    ...(behavioral ? { baseline_days: base.days, learning } : {}),
  };
  const refusedFundsRead =
    g.code === "KEY_ENUMERATION" &&
    g.events.find(
      (e) => e.error_code !== undefined && isVerifiedTrue(ctx.facts.reach.isFundsKey(keyOf(e), e.account, e.region)),
    );
  const burst = LOG_CODES.has(g.code) || g.crossRegion === true;
  const region = burst ? undefined : head.region;
  const regional = burst
    ? [...new Set([...new Map(g.events.map((e) => [e.region, e])).values(), ...g.events])]
    : g.events;
  const cited = refusedFundsRead ? [refusedFundsRead, ...regional.filter((e) => e !== refusedFundsRead)] : regional;
  if (burst) {
    const regions = [...new Set(g.events.map((e) => e.region))].sort();
    regions.forEach((r, i) => {
      facts[`region_${i + 1}`] = r;
    });
  }
  const f = makeFinding(rule, ctx.clock, {
    conditionKeys: conditionKeys(g.code, g.subject, g.account, region),
    ...(region ? { region } : {}),
    mode: behavioral ? "behavioral" : "log",
    title:
      (g.code === "KEY_ENUMERATION" || g.code === "SIGN_VOLUME_SPIKE") && facts.denied
        ? requestTitles[RULE_ID]
        : TITLES[g.code],
    account: g.account,
    resources:
      byKey && keyRes !== undefined
        ? [{ handle: keyRes.handle, type: "AWS::KMS::Key", asset_class: "signing_key" }]
        : [{ handle: head.principal.handle, type: "AWS::IAM::Principal", asset_class: "identity" }],
    ...(refusedFundsRead ? { coverage_note: "A public key read on a funds key was refused." } : {}),
    evidence: cited.slice(0, MAX_CITATIONS).map((e) => citeEvent(e, burst ? [...FIELDS, "region"] : FIELDS)),
    facts,
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: ["T1496", "T1078.004"], sources: [...SOURCES] },
    exposure: graded.exposure,
  });
  return learning ? { ...f, state: "LEARNING" } : f;
}

const group = <T>(xs: readonly T[], key: (x: T) => string): Map<string, T[]> => {
  const m = new Map<string, T[]>();
  for (const x of xs) {
    const k = key(x);
    const l = m.get(k);
    if (l === undefined) m.set(k, [x]);
    else l.push(x);
  }
  return m;
};

export const V005: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "KMS Sign behavior",
  titles: [...Object.values(TITLES), requestTitles[RULE_ID]],
  pack: "crypto-signing",
  mode: ["behavioral", "log"],
  band: ["high", "critical"],
  sources: [...SOURCES],
  needs: [...new Set(CODES.flatMap(needsOf))],
  eventWatch: [...WATCH],
  checkFact: "code",
  checks: CHECKS,
  warmDays: WARM_DAYS,
  remediation: "R-11",
  fixtures: {
    positive: [
      "fixtures/rules/V-005/pos/new-signer-split-and-spike.json",
      "fixtures/rules/V-005/pos/refusals-and-key-enumeration.json",
      "fixtures/rules/V-005/pos/new-signer-learning.json",
    ],
    negative: ["fixtures/rules/V-005/neg/known-signers-services-and-low-volume.json"],
    empty: ["fixtures/rules/V-005/empty/events-receipt-failed.json"],
  },
  evaluate(ctx) {
    const events = [...ctx.events].filter(judged).sort(byTime);
    const history = roleHistory(ctx.aggregates, events);
    const baselines = new Map<AccountId, Baseline>();
    const baseFor = (a: AccountId, region: string): Baseline => {
      const scope = historyKey(RULE_ID, a, region);
      let b = baselines.get(scope);
      if (b === undefined) {
        b = baselineOf(history, ctx.clock.now, a, region);
        baselines.set(scope, b);
      }
      return b;
    };
    const out: Finding[] = [];
    const make = (g: Group): void => {
      const bases = [...new Set(g.events.map((e) => e.region))].map((region) => baseFor(g.account, region));
      const base = bases.reduce((least, observed) => (observed.days < least.days ? observed : least));
      out.push(finding(V005, ctx, g, base));
    };

    const critical = (e: EventRecord) =>
      isVerifiedTrue(ctx.facts.reach.callerEscalates([e])) ||
      isVerifiedTrue(ctx.facts.reach.isFundsKey(keyOf(e), e.account, e.region));
    const signs = events.filter((e) => e.event_name === "Sign");
    // SIGN_PAIR_NEW, SIGN_VOLUME_SPIKE: per principal, a role's sessions together.
    for (const [, es] of group(signs, (e) => `${e.account}|${e.region}|${baselinePrincipal(e)}`)) {
      const head = es[0] as EventRecord;
      const base = baseFor(head.account, head.region);
      const p = baselinePrincipal(head);
      const fresh = es.filter((e) => {
        const k = keyOf(e);
        return e.error_code === undefined && k !== undefined && !base.pairs.has(`${k}|${p}`);
      });
      if (fresh.length > 0) {
        const keys = new Set(fresh.map((e) => keyOf(e)));
        make({
          code: "SIGN_PAIR_NEW",
          account: head.account,
          subject: p,
          events: fresh,
          extra: { keys: keys.size },
        });
      }
    }
    for (const crossRegion of [false, true]) {
      const scope = (e: EventRecord) => (crossRegion ? e.account : `${e.account}|${e.region}`);
      const spansRegions = (events: readonly EventRecord[]) => new Set(events.map((e) => e.region)).size > 1;
      for (const [, es] of group(signs, (e) => `${scope(e)}|${baselinePrincipal(e)}`)) {
        if (crossRegion && !spansRegions(es)) continue;
        const head = es[0] as EventRecord;
        const p = baselinePrincipal(head);
        const bases = [...new Set(es.map((e) => e.region))].map((region) => baseFor(head.account, region));
        const histories = bases.flatMap((base) => {
          const history = base.daily.get(p);
          return history?.some((n) => n > 0) ? [history] : [];
        });
        if (crossRegion && histories.length) histories.push(combinedVolume(bases, p));
        const first = histories[0];
        if (first === undefined) continue;
        const history = histories.reduce(
          (least, local) => (volumeBar(local) < volumeBar(least) ? local : least),
          first,
        );
        const hour = outcomeHour(es, (e) => e.tid, Math.floor(volumeBar(history)) + 1, critical);
        if (hour === null || (crossRegion && !spansRegions(hour))) continue;
        make({
          code: "SIGN_VOLUME_SPIKE",
          account: head.account,
          subject: p,
          events: hour,
          crossRegion,
          extra: { daily_mean: Math.round(history.reduce((a, b) => a + b, 0) / history.length) },
        });
      }
      for (const [, es] of group(
        signs.filter((e) => e.error_code === undefined && keyOf(e) !== undefined),
        (e) => `${scope(e)}|${keyOf(e)}`,
      )) {
        if (crossRegion && !spansRegions(es)) continue;
        const head = es[0] as EventRecord;
        const key = keyOf(head) as KeyedHash;
        const hour = densestHour(es, (e) => e.principal.arn_h, SPLIT_MIN_PRINCIPALS);
        if (hour === null) continue;
        const per = group(hour, (e) => e.principal.arn_h);
        const counts = [...per.values()].map((l) => l.length);
        const strong = [...per.entries()].filter(([, l]) => l.length >= SPLIT_MIN_EACH);
        if (strong.length < SPLIT_MIN_PRINCIPALS) continue;
        const sizes = strong.map(([, l]) => l.length);
        if (Math.max(...sizes) > SPLIT_EVENNESS * Math.min(...sizes)) continue;
        const newcomers = strong.filter(([, calls]) =>
          calls.some((e) => !baseFor(e.account, e.region).pairs.has(`${key}|${baselinePrincipal(e)}`)),
        ).length;
        if (newcomers < 2) continue;
        const events = strong.flatMap(([, l]) => l).sort(byTime);
        if (crossRegion && !spansRegions(events)) continue;
        make({
          code: "SIGN_SPLIT",
          account: head.account,
          subject: key,
          events,
          crossRegion,
          extra: { principals: strong.length, new_principals: newcomers, busiest: Math.max(...counts) },
        });
      }
    }

    // SIGN_REFUSED_BURST, KEY_ENUMERATION: per principal.
    const refused = events.filter(
      (e) => ["Sign", "Decrypt", "Encrypt"].includes(e.event_name) && e.error_code !== undefined,
    );
    for (const [, es] of group(refused, (e) => `${e.account}|${e.principal.arn_h}`)) {
      const hour = densestHour(es, (e) => e.tid, REFUSED_PER_HOUR + 1);
      if (hour === null) continue;
      const head = hour[0] as EventRecord;
      make({
        code: "SIGN_REFUSED_BURST",
        account: head.account,
        subject: head.principal.arn_h,
        events: hour,
        extra: {},
      });
    }
    const reads = events.filter((e) => e.event_name === "GetPublicKey" && keyOf(e) !== undefined);
    for (const [, es] of group(reads, (e) => `${e.account}|${e.principal.arn_h}`)) {
      const hour = outcomeHour(es, (e) => keyOf(e) as string, ENUM_KEYS + 1, critical);
      if (hour === null) continue;
      const head = hour[0] as EventRecord;
      make({
        code: "KEY_ENUMERATION",
        account: head.account,
        subject: head.principal.arn_h,
        events: hour,
        extra: { keys: new Set(hour.map((e) => keyOf(e))).size },
      });
    }
    return gateChecks(V005, ctx, out);
  },
  fingerprint(f) {
    return fingerprintFor(
      RULE_ID,
      ruleMajor(VERSION),
      conditionKeys(
        String(f.facts.code),
        String(f.facts.code === "SIGN_SPLIT" ? f.facts.key_h : f.facts.principal_h),
        f.account,
        f.region,
      ),
    );
  },
};
