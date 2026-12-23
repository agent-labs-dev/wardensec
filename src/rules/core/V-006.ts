import type { EventRecord, Facts, FieldPath, Finding, KeyedHash, SourceRef } from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { cite, citeEvent, lastCallOf, makeFinding, resourceOf } from "../build.js";
import { gateChecks } from "../checks.js";
import { isVerifiedFalse, isVerifiedTrue, unknown, type VerifiedFact, verified } from "../facts/index.js";
import { FUNDS_SPEC, isSigningKey } from "../shared/keys.js";
import { MORE, PerCallKeys } from "../shared/per-call.js";
import { byTime } from "../shared/windows.js";
import { type CheckDecl, type Rule, type RuleCtx, type RuleNeed, stateSnapshot } from "../types.js";

// V-006 Key control plane (row V-006; aws).
const RULE_ID = "V-006";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws CS-04"];
// Days of the sign family a run needs before a key with no recorded use is called unused rather than unknown.
export const USE_DAYS = 7;
const MAX_CITATIONS = 25;

export const TITLES = {
  KEY_DISABLED_IN_USE: "Key disabled or scheduled for deletion while in use",
  ALIAS_REPOINTED: "Key alias moved to a different key",
  KEY_REPLICATED: "Key replicated to another Region",
  KEY_MATERIAL_IMPORTED: "Key material imported into a key",
  KEY_POLICY_REPLACED: "Key policy replaced",
  SIGN_GRANT_CREATED: "Grant created that lets its holder sign",
  SIGNING_KEY_ADDED: "Signing key added since the previous run",
  SIGNING_KEY_CHANGED: "Signing key changed since the previous run",
} as const;
export type Code = keyof typeof TITLES;
export const CODES = Object.keys(TITLES) as Code[];

// Each log check's calls: the event source is always KMS.
const CALLS: Readonly<Record<Exclude<Code, "SIGNING_KEY_ADDED" | "SIGNING_KEY_CHANGED">, readonly RuleNeed[]>> = {
  KEY_DISABLED_IN_USE: ["ev:tamper/ScheduleKeyDeletion", "ev:tamper/DisableKey"],
  ALIAS_REPOINTED: ["ev:key_control/UpdateAlias"],
  KEY_REPLICATED: ["ev:key_control/ReplicateKey"],
  KEY_MATERIAL_IMPORTED: ["ev:key_control/ImportKeyMaterial"],
  KEY_POLICY_REPLACED: ["ev:exposure/PutKeyPolicy"],
  SIGN_GRANT_CREATED: ["ev:exposure/CreateGrant"],
};
type LogCode = keyof typeof CALLS;
const LOG_CODES = Object.keys(CALLS) as LogCode[];
const nameOf = (n: RuleNeed): string => n.slice(n.indexOf("/") + 1);
const NAMES: Readonly<Record<LogCode, readonly string[]>> = Object.fromEntries(
  LOG_CODES.map((c) => [c, CALLS[c].map(nameOf)]),
) as Record<LogCode, string[]>;

export const CHECKS: readonly CheckDecl[] = CODES.map((code) =>
  code === "SIGNING_KEY_ADDED" || code === "SIGNING_KEY_CHANGED"
    ? { id: code, mode: "diff" as const, needs: ["kms.key" as RuleNeed], titles: [TITLES[code]] }
    : { id: code, mode: "log" as const, needs: [...CALLS[code]], titles: [TITLES[code]] },
);
const WATCH = [...new Set(LOG_CODES.flatMap((c) => NAMES[c]))];
const EVENT_FIELDS: FieldPath[] = [
  "event_name",
  "error_code",
  "principal.arn_h",
  "principal.type",
  "principal.in_org",
  "deployer_via",
];

const keyOf = (e: EventRecord): KeyedHash | undefined => e.resources.find((r) => /KMS::Key$/.test(r.type))?.arn_h;

function codeOf(e: EventRecord): LogCode | null {
  if (e.event_source !== "kms.amazonaws.com" || e.error_code !== undefined) return null;
  if (e.principal.type === "AWSService" || e.principal.slr === true) return null;
  // The pipeline's own call: CloudFormation acting through a deployer role.
  if (e.deployer_via === "iac") return null;
  for (const code of LOG_CODES) {
    if (!NAMES[code].includes(e.event_name)) continue;
    // A grant is a signing grant only when it names Sign.
    if (code === "SIGN_GRANT_CREATED" && e.request["operations.sign"] !== true) return null;
    return code;
  }
  return null;
}

// ---- log findings ----

function logFinding(
  rule: Rule,
  ctx: RuleCtx,
  code: LogCode,
  events: EventRecord[],
  inUseFact: VerifiedFact<boolean> | undefined,
  extra: Facts,
  more: boolean,
): Finding {
  const head = events[0] as EventRecord;
  const perCall = !head.principal.is_deployer && !more;
  const fundsFacts = events.map((e) => ctx.facts.reach.isFundsKey(keyOf(e), e.account, e.region));
  const fundsFact =
    fundsFacts.find((f) => isVerifiedTrue(f)) ??
    fundsFacts.find((f) => f.status === "unknown") ??
    fundsFacts[0] ??
    unknown("reach", "is_funds_key", "no_events", { source: "kms.key", kind: "none", observed_at: null });
  const funds = isVerifiedTrue(fundsFact);
  const outsideFact = ctx.facts.reach.callerOutsideOrgAny(events);
  const rootFact = ctx.facts.reach.callerRootAny(events);
  const escalatesFact = ctx.facts.reach.callerEscalates(events);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: "high",
    ceiling: "critical",
    band: rule.band,
    escalate: [
      ...(inUseFact === undefined ? [] : [{ when: inUseFact, to: "critical" as const }]),
      { when: fundsFact, to: "critical" },
      { when: escalatesFact, to: "critical" },
    ],
    externalPrincipal: outsideFact,
    basis: [rootFact],
  });
  const facts: Facts = {
    check: code,
    principal_h: head.principal.arn_h,
    principal_type: head.principal.type,
    calls: events.length,
    ...lastCallOf(events),
    outside_org: isVerifiedTrue(outsideFact),
    by_root: isVerifiedTrue(rootFact),
    funds_key: funds,
    direct_deployer: events.some((e) => e.deployer_via === "direct" || e.deployer_via === "iac_tainted"),
    ...(perCall ? { per_call: true } : {}),
    ...(more ? { per_call_more: true } : {}),
    ...extra,
  };
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [
      code,
      `p:${head.principal.arn_h}`,
      `acct:${head.account}`,
      ...(perCall ? [`e:${head.tid}`] : more ? [`e:${MORE}`] : []),
    ],
    mode: "log",
    title: TITLES[code],
    account: head.account,
    resources: [{ handle: head.principal.handle, type: "AWS::IAM::Principal", asset_class: "identity" }],
    evidence: events.slice(0, MAX_CITATIONS).map((e) => citeEvent(e, EVENT_FIELDS)),
    facts,
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: ["T1485", "T1098"], sources: [...SOURCES] },
    exposure: graded.exposure,
  });
}

function logFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const buckets = new Map<string, { code: LogCode; events: EventRecord[]; more: boolean }>();
  const calls = new PerCallKeys();
  for (const e of [...ctx.events].sort(byTime)) {
    const code = codeOf(e);
    if (code === null) continue;
    // Each call by anyone but a deployment identity is its own finding: a repeat is never folded into a held one.
    const base = `${code}|${e.account}|${e.principal.arn_h}`;
    // Past the per-call bound, one finding gathers the rest of the burst.
    const part = e.principal.is_deployer ? null : calls.key(base, e.tid);
    const k = part === null ? base : `${base}|${part}`;
    const b = buckets.get(k);
    if (b === undefined) buckets.set(k, { code, events: [e], more: part === MORE });
    else b.events.push(e);
  }
  const out: Finding[] = [];
  for (const { code, events, more } of buckets.values()) {
    if (code !== "KEY_DISABLED_IN_USE") {
      out.push(logFinding(rule, ctx, code, events, undefined, {}, more));
      continue;
    }
    // A key with no use in a long enough baseline is no loss; the rest are filed with what is known of their use.
    const paired = events.map((e) => ({ e, state: ctx.facts.use.kmsKeySignedRecently(keyOf(e), e.account, e.region) }));
    const keptPairs = paired.filter((p) => !isVerifiedFalse(p.state));
    const firstPair = keptPairs[0];
    if (firstPair === undefined) continue;
    const kept = keptPairs.map((p) => p.e);
    const inUse = keptPairs.filter((p) => isVerifiedTrue(p.state)).map((p) => p.e);
    const inUseFact = keptPairs.find((p) => isVerifiedTrue(p.state))?.state ?? firstPair.state;
    const baselineDays = keptPairs.reduce(
      (days, p) => Math.min(days, p.state.baselineDays),
      firstPair.state.baselineDays,
    );
    out.push(
      logFinding(
        rule,
        ctx,
        code,
        kept,
        inUseFact,
        {
          keys_in_use: new Set(inUse.map(keyOf)).size,
          keys_use_unknown: new Set(kept.filter((e) => !inUse.includes(e)).map(keyOf)).size,
          use_known: keptPairs.every((p) => isVerifiedTrue(p.state)),
          baseline_days: baselineDays,
        },
        more,
      ),
    );
  }
  return out;
}

// ---- diff findings ----

const KEY_FIELDS: FieldPath[] = ["material.KeyUsage", "material.KeySpec", "material.KeyState", "material.Enabled"];

function diffFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  // The first run's inventory is the baseline, not a set of additions.
  if (isVerifiedTrue(ctx.facts.environment.isBootstrap())) return [];
  const out: Finding[] = [];
  const records = [...stateSnapshot(ctx).byKind("kms.key")].sort((a, b) =>
    a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0,
  );
  for (const record of records) {
    if (!isSigningKey(record.material)) continue;
    const change = ctx.diff.byEid(record.eid);
    if (change === undefined || change.kind === "GONE") continue;
    const isFunds = record.material.KeySpec === FUNDS_SPEC;
    const paths = change.changed_paths.map((p) => p.path).filter((p) => p.startsWith("material."));
    if (change.kind === "CHANGED" && paths.length === 0) continue;
    const code: Code = change.kind === "NEW" ? "SIGNING_KEY_ADDED" : "SIGNING_KEY_CHANGED";
    const policy = paths.some((p) => p === "material.Policy" || p.startsWith("material.Policy."));
    const prov = {
      source: record.kind,
      kind: "evidence" as const,
      observed_at: record.observed_at,
      refs: [record.eid],
    };
    const fundsFact = verified("reach", "funds_key", isFunds, prov);
    const critFact = verified(
      "reach",
      "funds_key_control_change",
      isFunds && (code === "SIGNING_KEY_ADDED" || policy),
      prov,
    );
    const graded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: "high",
      ceiling: "critical",
      band: rule.band,
      escalate: [{ when: critFact, to: "critical" }],
      basis: [fundsFact],
    });
    out.push(
      makeFinding(rule, ctx.clock, {
        conditionKeys: [code, record.eid],
        mode: "diff",
        title: TITLES[code],
        account: record.source.account,
        region: record.source.region,
        resources: [resourceOf(record)],
        evidence: [
          cite(record, (code === "SIGNING_KEY_ADDED" ? KEY_FIELDS : paths).slice(0, MAX_CITATIONS) as FieldPath[]),
        ],
        facts: {
          check: code,
          funds_key: isFunds,
          ...(code === "SIGNING_KEY_CHANGED" ? { changed_paths: paths.length, policy_changed: policy } : {}),
        },
        floor: graded.floor,
        ceiling: graded.ceiling,
        attack: { attck: ["T1098"], sources: [...SOURCES] },
        exposure: graded.exposure,
      }),
    );
  }
  return out;
}

export const V006: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Key control plane",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["log", "state", "diff"],
  band: ["high", "critical"],
  sources: [...SOURCES],
  needs: [...new Set(CHECKS.flatMap((c) => c.needs))],
  eventWatch: [...WATCH],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-11",
  fixtures: {
    positive: [
      "fixtures/rules/V-006/pos/disabled-in-use-and-key-edits.json",
      "fixtures/rules/V-006/pos/signing-key-added-and-changed.json",
    ],
    negative: ["fixtures/rules/V-006/neg/pipeline-calls-unused-keys-and-unchanged.json"],
    empty: ["fixtures/rules/V-006/empty/events-receipt-failed.json"],
  },
  evaluate(ctx) {
    return gateChecks(V006, ctx, [...logFindings(V006, ctx), ...diffFindings(V006, ctx)]);
  },
  fingerprint(f) {
    const subject = f.facts.principal_h !== undefined ? `p:${String(f.facts.principal_h)}` : (f.evidence[0]?.ref ?? "");
    return fingerprintFor(
      RULE_ID,
      ruleMajor(VERSION),
      f.facts.principal_h !== undefined
        ? [
            String(f.facts.check),
            subject,
            `acct:${f.account}`,
            ...(f.facts.per_call === true
              ? [`e:${f.evidence[0]?.ref ?? ""}`]
              : f.facts.per_call_more === true
                ? [`e:${MORE}`]
                : []),
          ]
        : [String(f.facts.check), subject],
    );
  },
};
