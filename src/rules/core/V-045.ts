import { type EmberDisposition, emberTouchKey, isExpectedEmberTouch } from "../../embers/controls.js";
import { EMBER_TARGET_FIELD } from "../../model/decoy-words.js";
import type {
  AccountId,
  EmberTouch,
  EventRecord,
  EvidenceCitation,
  Facts,
  FieldPath,
  Finding,
  FindingResource,
  KeyedHash,
  ReceiptReason,
  Sev,
  Sha256Hex,
} from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { cite, citeEvent, lastCallOf, makeFinding } from "../build.js";
import { EMBER_CHECKS, EMBER_TITLES, type EmberCheck, KMS_USE_NAMES, ORDER_ELIGIBLE_CHECKS } from "../clauses/V-045.js";
import { checkCoverage } from "../engine.js";
import { citationProvenance, type VerifiedFact, verified } from "../facts/index.js";
import { MORE, PerCallKeys } from "../shared/per-call.js";
import { requestTitles } from "../shared/request-titles.js";
import { byTime } from "../shared/windows.js";
import type { CheckDecl, Rule, RuleCtx, RuleNeed, UnobservedScope } from "../types.js";
import { stateSnapshot } from "../types.js";

// V-045 Decoy touched.
const RULE_ID = "V-045";
const VERSION = "1.0";
const SOURCES = ["attck T1552", "attck T1078.004"] as const;
const MAX_CITED = 25;

export { EMBER_CHECKS as CODES, EMBER_TITLES as TITLES };

/** Every check, for policy/bind.ts CLASS_ACCEPTANCE_REFUSED (held equal by V-045.test.ts). */
export const NO_CLASS_ACCEPTANCE: readonly EmberCheck[] = Object.values(EMBER_CHECKS);

const t = (c: EmberCheck): string[] => [EMBER_TITLES[c]];

export const CHECKS: readonly CheckDecl[] = [
  { id: EMBER_CHECKS.key_used, mode: "log", needs: ["ev:ember_probe"], titles: t("EMBER_KEY_USED") },
  {
    id: EMBER_CHECKS.role_assumed,
    mode: "log",
    needs: ["ev:ember_probe/AssumeRole"],
    titles: t("EMBER_ROLE_ASSUMED"),
  },
  { id: EMBER_CHECKS.parameter_read, mode: "log", needs: ["ev:ember_probe"], titles: t("EMBER_PARAMETER_READ") },
  { id: EMBER_CHECKS.secret_read, mode: "log", needs: ["ev:ember_probe"], titles: t("EMBER_SECRET_READ") },
  { id: EMBER_CHECKS.kms_used, mode: "log", needs: ["ev:sign"], titles: t("EMBER_KMS_USED") },
  {
    id: EMBER_CHECKS.altered,
    mode: "log",
    needs: ["ev:key", "ev:trust"],
    optional: ["ev:tamper", "ev:write_sample"],
    titles: t("EMBER_ALTERED"),
  },
  { id: EMBER_CHECKS.inspected, mode: "log", needs: ["ev:ember_probe"], titles: t("EMBER_INSPECTED") },
  { id: EMBER_CHECKS.last_used, mode: "state", needs: ["iam.credential_report"], titles: t("EMBER_LAST_USED_CHANGED") },
  { id: EMBER_CHECKS.state, mode: "state", needs: ["iam.access_key", "iam.role"], titles: t("EMBER_STATE") },
];

const FLOOR: Readonly<Record<EmberCheck, Sev>> = {
  EMBER_KEY_USED: "critical",
  EMBER_ROLE_ASSUMED: "critical",
  EMBER_PARAMETER_READ: "critical",
  EMBER_SECRET_READ: "critical",
  EMBER_KMS_USED: "critical",
  EMBER_ALTERED: "critical",
  EMBER_INSPECTED: "high",
  EMBER_LAST_USED_CHANGED: "critical",
  EMBER_STATE: "high",
};

const key = (source: string, name: string): string => `${source}|${name}`;
const PARAMETER_READS: ReadonlySet<string> = new Set(["GetParameter", "GetParameters", "GetParametersByPath"]);
const SECRET_READS: ReadonlySet<string> = new Set(["GetSecretValue", "BatchGetSecretValue"]);

// The writes that neutralise an ember (State), by service and name: AWS's closed vocabulary.
const ALTERS: ReadonlySet<string> = new Set([
  key("iam.amazonaws.com", "UpdateAccessKey"),
  key("iam.amazonaws.com", "DeleteAccessKey"),
  key("iam.amazonaws.com", "UpdateAssumeRolePolicy"),
  key("iam.amazonaws.com", "DeleteRole"),
  key("ssm.amazonaws.com", "DeleteParameter"),
  key("ssm.amazonaws.com", "DeleteParameters"),
  key("secretsmanager.amazonaws.com", "DeleteSecret"),
  key("secretsmanager.amazonaws.com", "PutResourcePolicy"),
  key("kms.amazonaws.com", "ScheduleKeyDeletion"),
  key("kms.amazonaws.com", "DisableKey"),
]);

/** The exact metadata action list. */
export const METADATA_ACTIONS: ReadonlySet<string> = new Set([
  "ListAccessKeys",
  "GetAccessKeyLastUsed",
  "GetRole",
  "ListRoleTags",
  "ListSecrets",
  "DescribeSecret",
  "DescribeParameters",
  "DescribeKey",
  "ListResourceTags",
  "GetKeyPolicy",
  "ListGrants",
]);

const EVENT_FIELDS: FieldPath[] = ["event_name", "event_source", "error_code", "ember", "principal.arn_h"];

function byTid(a: EventRecord, b: EventRecord): number {
  return a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0;
}

// Warden's own read session: the role is one of the install's (by the AWS-written session issuer) and the session
// carries the run's sourceIdentity form. The session name is never read: anyone may choose one.
function ownReadSession(e: EventRecord, self: ReadonlySet<KeyedHash>): boolean {
  const issuer = e.principal.session_issuer_h;
  return e.principal.wd_run === true && issuer !== undefined && self.has(issuer);
}

/** Which check one touch of one event belongs to; null for an excluded metadata call. */
export function classify(e: EventRecord, touch: EmberTouch, self: ReadonlySet<KeyedHash>): EmberCheck | null {
  const src = e.event_source;
  const name = e.event_name;
  if (touch.via === "caller" && touch.kind === "access_key") return "EMBER_KEY_USED";
  if (touch.kind === "role" && (touch.via === "caller" || (src === "sts.amazonaws.com" && name === "AssumeRole")))
    return "EMBER_ROLE_ASSUMED";
  if (touch.kind === "parameter" && src === "ssm.amazonaws.com" && PARAMETER_READS.has(name)) {
    return "EMBER_PARAMETER_READ";
  }
  if (touch.kind === "secret" && src === "secretsmanager.amazonaws.com" && SECRET_READS.has(name)) {
    return "EMBER_SECRET_READ";
  }
  if (touch.kind === "kms_key" && src === "kms.amazonaws.com" && KMS_USE_NAMES.has(name)) return "EMBER_KMS_USED";
  if (ALTERS.has(key(src, name))) return "EMBER_ALTERED";
  if (METADATA_ACTIONS.has(name) && (e.principal.slr === true || ownReadSession(e, self))) return null;
  return "EMBER_INSPECTED";
}

interface Group {
  check: EmberCheck;
  touch: EmberTouch;
  disposition: EmberDisposition | undefined;
  events: EventRecord[];
  // "" grouped; a call's tid; MORE past the per-call bound.
  part: string;
}

function eventKeys(check: EmberCheck, account: string, h: string, principal: string): string[] {
  return [check, `account:${account}`, `ember:${h}`, `principal:${principal}`];
}

function dispositionKeys(label: unknown, decision: unknown): string[] {
  return typeof label === "string" && typeof decision === "string" ? [label, `decision:${decision}`] : [];
}

function stateKeys(check: EmberCheck, account: string, h: string): string[] {
  return [check, `account:${account}`, `ember:${h}`];
}

function emit(
  rule: Rule,
  ctx: RuleCtx,
  s: {
    check: EmberCheck;
    mode: "log" | "state";
    account: AccountId;
    conditionKeys: string[];
    evidence: EvidenceCitation[];
    resources: FindingResource[];
    facts: Facts;
    external?: VerifiedFact<boolean>;
    roleSession?: boolean;
    disposition?: EmberDisposition;
  },
): Finding {
  const expected = isExpectedEmberTouch(s.disposition?.label);
  const floor = expected ? "info" : FLOOR[s.check];
  const prov = citationProvenance(ctx, s.evidence, RULE_ID);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: floor,
    ceiling: floor,
    band: expected ? ["info", "info"] : rule.band,
    ...(s.external === undefined ? {} : { externalPrincipal: s.external }),
    basis: [verified("use", `ember_${s.check.toLowerCase()}`, true, prov)],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: s.conditionKeys,
    mode: s.mode,
    title:
      s.mode === "log" && s.facts.denied === s.facts.events && s.check !== "EMBER_KEY_USED"
        ? requestTitles[RULE_ID]
        : EMBER_TITLES[s.check],
    account: s.account,
    resources: s.resources,
    evidence: s.evidence,
    facts: {
      ...s.facts,
      check: s.check,
      order_eligible: !expected && s.roleSession !== true && ORDER_ELIGIBLE_CHECKS.includes(s.check),
      ...(s.disposition === undefined
        ? {}
        : { ember_label: s.disposition.label, ember_decision: s.disposition.decision }),
    },
    ...(expected
      ? {
          coverage_note:
            s.disposition?.label === "drill" ? "Signed decoy drill" : "Read covered by a signed decoy exception",
        }
      : {}),
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: [], sources: [...SOURCES] },
    exposure: graded.exposure,
  });
}

// One finding per (check, account, ember, caller) over the window for a deployment identity, and for a look at a decoy's
// metadata; any other caller's use of a decoy is its own finding per call, so a repeat is never folded into a held one.
function eventFindings(rule: Rule, ctx: RuleCtx, live: ReadonlySet<string>): Finding[] {
  const self = new Set(ctx.run.self_principals_h);
  const groups = new Map<string, Group>();
  const calls = new PerCallKeys();
  for (const e of [...ctx.events].sort(byTime)) {
    for (const touch of e.ember ?? []) {
      const check = classify(e, touch, self);
      if (check === null || !live.has(check)) continue;
      const disposition = ctx.embers?.touch_decisions?.[e.tid]?.[emberTouchKey(touch)];
      const base = [
        ...eventKeys(check, e.account, touch.h, e.principal.arn_h),
        disposition?.decision ?? "",
        disposition?.label ?? "",
      ].join("|");
      const part = e.principal.is_deployer || check === "EMBER_INSPECTED" ? "" : calls.key(base, e.tid);
      const k = `${base}|${part}`;
      const g = groups.get(k);
      if (g === undefined) groups.set(k, { check, touch, disposition, events: [e], part });
      else if (!g.events.includes(e)) g.events.push(e);
    }
  }
  const out: Finding[] = [];
  for (const k of [...groups.keys()].sort()) {
    const g = groups.get(k) as Group;
    const list = [...g.events].sort(byTid);
    const first = list[0] as EventRecord;
    const perCall = g.part !== "" && g.part !== MORE;
    const more = g.part === MORE;
    const withDecoy = list.some((e) => e.ember?.some(({ via }) => via === "caller"));
    out.push(
      emit(rule, ctx, {
        check: g.check,
        mode: "log",
        account: first.account,
        conditionKeys: [
          ...eventKeys(g.check, first.account, g.touch.h, first.principal.arn_h),
          ...dispositionKeys(g.disposition?.label, g.disposition?.decision),
          ...(perCall ? [`e:${first.tid}`] : more ? [`e:${MORE}`] : []),
        ],
        evidence: list
          .slice(0, MAX_CITED)
          .map((e) => citeEvent(e, withDecoy ? EVENT_FIELDS : [...EVENT_FIELDS, EMBER_TARGET_FIELD])),
        // The caller, never the decoy. A call made with a decoy has no other caller to name, whatever it was made on.
        resources: withDecoy
          ? []
          : [{ handle: first.principal.handle, type: `principal:${first.principal.type}`, asset_class: "identity" }],
        facts: {
          ember_h: g.touch.h,
          ember_kind: g.touch.kind,
          field: g.touch.field,
          principal_h: first.principal.arn_h,
          principal_type: first.principal.type,
          in_org: first.principal.in_org,
          by_self: list.some((e) => ownReadSession(e, self)),
          events: list.length,
          ...lastCallOf(list),
          events_cited: Math.min(list.length, MAX_CITED),
          denied: list.filter((e) => e.error_code !== undefined).length,
          regions: new Set(list.map((e) => e.region)).size,
          ...(perCall ? { per_call: true } : {}),
          ...(more ? { per_call_more: true } : {}),
        },
        external: ctx.facts.ownership.callerOutsideOrg(first),
        roleSession: g.touch.kind === "role" && g.touch.via === "caller",
        ...(g.disposition === undefined ? {} : { disposition: g.disposition }),
      }),
    );
  }
  return out;
}

const STATE_FACTS = ["inactive", "trust_changed", "policy_changed", "attached"] as const;

function stateFindings(rule: Rule, ctx: RuleCtx, live: ReadonlySet<string>): Finding[] {
  const view = ctx.embers;
  if (view === undefined) return [];
  const snapshot = stateSnapshot(ctx);
  const out: Finding[] = [];
  const sorted = [...view.state].sort((a, b) => (a.h < b.h ? -1 : a.h > b.h ? 1 : 0));
  for (const s of sorted) {
    // Proof or silence: a judgement whose record the run does not hold is not made.
    const record = snapshot.byEid(s.eid) ?? ctx.snapshot.byEid(s.eid);
    if (record === undefined) continue;
    const account = s.account ?? ctx.run.hub_account;
    const evidence = [cite(record, [])];
    // The record is the decoy itself, so the finding cites it and names nothing (runbook R-23).
    const resources: FindingResource[] = [];
    if (live.has(EMBER_CHECKS.last_used) && s.last_used_moved === true) {
      out.push(
        emit(rule, ctx, {
          check: "EMBER_LAST_USED_CHANGED",
          mode: "state",
          account,
          conditionKeys: stateKeys("EMBER_LAST_USED_CHANGED", account, s.h),
          evidence,
          resources,
          facts: { ember_h: s.h, ember_kind: s.kind },
        }),
      );
    }
    if (!live.has(EMBER_CHECKS.state) || s.found === "unknown") continue;
    const changed = STATE_FACTS.filter((f) => s[f] === true);
    if (s.found === true && changed.length === 0) continue;
    const facts: Facts = { ember_h: s.h, ember_kind: s.kind, missing: s.found === false };
    for (const f of STATE_FACTS) facts[f] = s[f] === true;
    out.push(
      emit(rule, ctx, {
        check: "EMBER_STATE",
        mode: "state",
        account,
        conditionKeys: stateKeys("EMBER_STATE", account, s.h),
        evidence,
        resources,
        facts,
      }),
    );
  }
  return out;
}

const STOP_REASON: Readonly<Record<string, ReceiptReason>> = {
  Throttled: "Throttled",
  AccessDenied: "AccessDenied",
  SecondsBudget: "Timeout",
  // no key listing to sweep from: the profile does not read IAM, or the IAM read failed.
  ByProfile: "ByProfile",
  ReadFailed: "ReadFailed",
};

/** The sweep's gaps: EMBER_KEY_USED UNOBSERVED at each account-region where an ember key went unread. */
export function keySweepGaps(ctx: Pick<RuleCtx, "embers">): UnobservedScope[] {
  const out = new Map<string, UnobservedScope>();
  for (const cell of ctx.embers?.key_coverage ?? []) {
    for (const k of cell.keys) {
      if (k.state !== "unobserved") continue;
      const reason: ReceiptReason | undefined =
        k.reason === "over_cap"
          ? "BudgetExhausted"
          : k.reason === "unread"
            ? (STOP_REASON[k.stop ?? ""] ?? "BudgetExhausted")
            : undefined;
      const id = `${cell.account}|${cell.region}|${reason ?? ""}`;
      if (out.has(id)) continue;
      out.set(id, {
        rule_id: RULE_ID,
        check: EMBER_CHECKS.key_used,
        check_fact: "check",
        need: "ev:ember_probe",
        scope: { account: cell.account, region: cell.region },
        status: "PARTIAL",
        ...(reason === undefined ? {} : { reason }),
      });
    }
  }
  // An ember whose state the run could not judge holds the state checks UNOBSERVED at its own account (everywhere, for
  // one whose account is not known); every other ember is judged as usual.
  for (const gap of ctx.embers?.state_gaps ?? []) {
    for (const c of CHECKS) {
      if (c.mode !== "state" || c.needs[0] === undefined) continue;
      const id = `state|${c.id}|${gap.account ?? "*"}`;
      if (out.has(id)) continue;
      out.set(id, {
        rule_id: RULE_ID,
        check: c.id,
        check_fact: "check",
        need: c.needs[0],
        ...(gap.account === undefined ? {} : { scope: { account: gap.account, region: "global" } }),
        status: "PARTIAL",
      });
    }
  }
  return [...out.values()];
}

/**
 * Proof or silence: every V-045 check rests on the ember match set built from the signed `assets.embers` this run (the
 * normaliser's EventContext.embers and RuleCtx.embers are built together from it).
 */
export function emberWiringGaps(ctx: Pick<RuleCtx, "embers">): { check: string; need: RuleNeed }[] {
  const unwired = (c: (typeof CHECKS)[number]) => (c.needs[0] === undefined ? [] : [{ check: c.id, need: c.needs[0] }]);
  if (ctx.embers === undefined) return CHECKS.flatMap(unwired);
  // The match set and the sweep are wired, the per-ember state is not: its two checks stay UNOBSERVED.
  if (ctx.embers.state_read === false) return CHECKS.filter((c) => c.mode === "state").flatMap(unwired);
  return [];
}

export const V045: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Decoy touched",
  titles: [...Object.values(EMBER_TITLES), requestTitles[RULE_ID]],
  pack: "core",
  mode: ["log", "state"],
  band: ["info", "critical"],
  sources: [...SOURCES],
  needs: [
    "ev:ember_probe",
    "ev:ember_probe/AssumeRole",
    "ev:sign",
    "ev:key",
    "ev:trust",
    "iam.credential_report",
    "iam.access_key",
    "iam.role",
  ],
  eventWatch: [
    "GetSecretValue",
    "BatchGetSecretValue",
    "GetParameter",
    "GetParameters",
    "GetParametersByPath",
    "AssumeRole",
  ],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-23",
  fixtures: {
    positive: [
      "fixtures/rules/V-045/pos/ember-used.json",
      "fixtures/rules/V-045/pos/ember-altered-and-inspected.json",
      "fixtures/rules/V-045/pos/ember-state.json",
    ],
    negative: ["fixtures/rules/V-045/neg/own-metadata-reads.json"],
    empty: ["fixtures/rules/V-045/empty/events-receipt-failed.json"],
  },
  evaluate(ctx) {
    // A check whose events or records were not read emits nothing: the engine holds it UNOBSERVED.
    const live = new Set(checkCoverage(V045, ctx.coverage, ctx.held).flatMap((c) => (c.evaluable ? [c.check] : [])));
    return [...eventFindings(V045, ctx, live), ...stateFindings(V045, ctx, live)];
  },
  unobserved: keySweepGaps,
  unwired: emberWiringGaps,
  fingerprint(f): Sha256Hex {
    const check = String(f.facts.check) as EmberCheck;
    const h = String(f.facts.ember_h);
    if (check === "EMBER_LAST_USED_CHANGED" || check === "EMBER_STATE") {
      return fingerprintFor(RULE_ID, ruleMajor(VERSION), stateKeys(check, f.account, h));
    }
    const keys = [
      ...eventKeys(check, f.account, h, String(f.facts.principal_h)),
      ...dispositionKeys(f.facts.ember_label, f.facts.ember_decision),
    ];
    if (f.facts.per_call === true) keys.push(`e:${f.evidence[0]?.ref ?? ""}`);
    if (f.facts.per_call_more === true) keys.push(`e:${MORE}`);
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), keys);
  },
};
