import type {
  AccountId,
  AttckId,
  EventName,
  EventRecord,
  EvidenceCitation,
  Facts,
  FieldPath,
  Finding,
  FindingResource,
  KeyedHash,
  Region,
  Sev,
  Sha256Hex,
  SourceRef,
} from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { citeEvent, lastCallOf, makeFinding } from "../build.js";
import { type AnyVerifiedFact, type GradeStep, verified } from "../facts/index.js";
import { cognitoTitles, requestTitles } from "../shared/request-titles.js";
import type { Rule, RuleCtx } from "../types.js";

// V-020a User pool abuse slice, the first of V-020 (the cognito pack). A username never reaches a record
// (CloudTrail hides it on these calls, and the request allowlist would not carry it), so nothing here can name a
// customer (I5).
const RULE_ID = "V-020a";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["attck T1078.004", "attck T1136.003"];
const MAX_CITED_EVENTS = 25;
export const COGNITO_SOURCE = "cognito-idp.amazonaws.com";

export const CODES = ["ADMIN_CREATED", "POOL_LISTED", "SIGNUP_BURST", "POOL_CONFIG_CHANGED"] as const;
export type Code = (typeof CODES)[number];

export interface CheckSpec {
  clause: string;
  title: string;
  floor: Sev;
  ceiling: Sev;
  attck: readonly AttckId[];
}

export const CHECKS: Readonly<Record<Code, CheckSpec>> = {
  ADMIN_CREATED: {
    clause: "AdminCreateUser succeeded by a principal that is not the deploy pipeline",
    title: cognitoTitles.ADMIN_CREATED,
    floor: "medium",
    ceiling: "high",
    attck: ["T1136.003", "T1078.004"],
  },
  POOL_LISTED: {
    clause: "ListUsers by one principal at or above the volume threshold inside the window",
    title: cognitoTitles.POOL_LISTED,
    floor: "medium",
    ceiling: "high",
    attck: ["T1087.004"],
  },
  SIGNUP_BURST: {
    clause: "SignUp calls from one network outside the environment's own at or above the threshold inside the window",
    title: cognitoTitles.SIGNUP_BURST,
    floor: "low",
    ceiling: "medium",
    attck: ["T1136.003"],
  },
  POOL_CONFIG_CHANGED: {
    clause: "a user pool or app client created, changed or deleted by a principal that is not the deploy pipeline",
    title: cognitoTitles.POOL_CONFIG_CHANGED,
    floor: "medium",
    ceiling: "high",
    attck: ["T1556"],
  },
};

export const TITLES: Readonly<Record<Code, string>> = Object.fromEntries(
  CODES.map((c) => [c, CHECKS[c].title]),
) as Record<Code, string>;

export const EVENT_WATCH: readonly EventName[] = [
  "AdminCreateUser",
  "AdminSetUserPassword",
  "AdminAddUserToGroup",
  "AdminDeleteUser",
  "ListUsers",
  "SignUp",
  "CreateUserPoolClient",
  "UpdateUserPoolClient",
  "DeleteUserPoolClient",
  "UpdateUserPool",
  "DeleteUserPool",
];

const CONFIG_EVENTS: ReadonlySet<string> = new Set([
  "CreateUserPoolClient",
  "UpdateUserPoolClient",
  "DeleteUserPoolClient",
  "UpdateUserPool",
  "DeleteUserPool",
]);

// The classes that read as "a person somewhere": unknown, and the two the baked threat feeds give (a Tor exit, a listed
// address), which are that and worse.
const OUTSIDE_CLASSES: ReadonlySet<EventRecord["src"]["ip_class"]> = new Set(["unknown", "tor_exit", "known_bad"]);

const EVENT_FIELDS: Readonly<Record<Code, FieldPath[]>> = {
  ADMIN_CREATED: ["principal.arn_h", "principal.type", "principal.is_deployer", "event_name", "src.ip_class"],
  POOL_LISTED: ["principal.arn_h", "principal.type", "event_name", "read_only", "src.ip_class", "error_code"],
  SIGNUP_BURST: ["event_name", "error_code", "src.ip_class", "src.net_h"],
  POOL_CONFIG_CHANGED: ["principal.arn_h", "principal.type", "principal.is_deployer", "event_name", "src.ip_class"],
};

// Thresholds.
export const LIST_MIN = 20;
export const LIST_HIGH = 100;
export const SIGNUP_MIN = 10;
export const SIGNUP_MEDIUM = 25;
export const SIGNUP_FAILURE_SHARE = 0.5;
export const ADMIN_HIGH_USERS = 3;

function byTid(a: EventRecord, b: EventRecord): number {
  return a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0;
}

function regionOf(events: readonly EventRecord[]): Region | undefined {
  const regions = new Set(events.map((e) => e.region));
  return regions.size === 1 ? events[0]?.region : undefined;
}

function resourcesOf(events: readonly EventRecord[]): FindingResource[] {
  const out = new Map<KeyedHash, FindingResource>();
  for (const e of events) {
    if (e.principal.type === "Unknown") continue;
    if (!out.has(e.principal.arn_h)) {
      out.set(e.principal.arn_h, { handle: e.principal.handle, type: e.principal.type, asset_class: "identity" });
    }
  }
  return [...out.values()];
}

function groupBy(events: readonly EventRecord[], key: (e: EventRecord) => string): [string, EventRecord[]][] {
  const groups = new Map<string, EventRecord[]>();
  for (const e of events) {
    const k = key(e);
    const list = groups.get(k);
    if (list === undefined) groups.set(k, [e]);
    else list.push(e);
  }
  return [...groups.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1));
}

function pools(events: readonly EventRecord[]): number {
  return new Set(events.flatMap((e) => (typeof e.request.userPoolId === "string" ? [e.request.userPoolId] : []))).size;
}

// A person or a machine somebody holds credentials for, acting on its own: not a service, not a pipeline.
function byHand(e: EventRecord): boolean {
  return (
    e.event_source === COGNITO_SOURCE &&
    e.error_code === undefined &&
    !e.principal.is_deployer &&
    e.principal.type !== "AWSService" &&
    e.principal.type !== "Unknown" &&
    e.invoked_by === undefined
  );
}

interface LogSpec {
  code: Code;
  account: AccountId;
  events: EventRecord[];
  conditionKeys: readonly string[];
  facts: Facts;
  base: Sev;
  escalate?: readonly GradeStep[];
  basis?: readonly AnyVerifiedFact[];
}

function emit(rule: Rule, ctx: RuleCtx, spec: LogSpec): Finding {
  const check = CHECKS[spec.code];
  const events = [...spec.events].sort(byTid);
  const cited = events.slice(0, MAX_CITED_EVENTS);
  const evidence: EvidenceCitation[] = cited.map((e) => citeEvent(e, EVENT_FIELDS[spec.code]));
  const region = regionOf(events);
  const graded = ctx.facts.grade({
    ruleId: rule.id,
    base: spec.base,
    ceiling: check.ceiling,
    band: rule.band,
    ...(spec.escalate === undefined ? {} : { escalate: spec.escalate }),
    ...(spec.basis === undefined ? {} : { basis: spec.basis }),
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: spec.conditionKeys,
    mode: "log",
    title: spec.code === "SIGNUP_BURST" && spec.facts.failed ? requestTitles[RULE_ID] : check.title,
    account: spec.account,
    ...(region !== undefined ? { region } : {}),
    resources: resourcesOf(events),
    evidence,
    facts: {
      ...spec.facts,
      code: spec.code,
      events: events.length,
      events_cited: cited.length,
      pools: pools(events),
      ...lastCallOf(events),
    },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: [...check.attck], sources: [...SOURCES] },
    exposure: graded.exposure,
  });
}

// Accounts minted by hand: one finding per (account, principal), with the passwords set and groups granted by the same
// principal in the window counted beside the users, since a user with a permanent password in an admin group is a
// working login and not a stub.
function adminCreated(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const byHandEvents = ctx.events.filter(byHand);
  const created = byHandEvents.filter((e) => e.event_name === "AdminCreateUser");
  for (const [, events] of groupBy(created, (e) => `${e.account}|${e.principal.arn_h}`)) {
    const first = events[0] as EventRecord;
    const same = byHandEvents.filter(
      (e) =>
        e.account === first.account &&
        e.principal.arn_h === first.principal.arn_h &&
        e.event_name !== "AdminCreateUser",
    );
    const passwords = same.filter((e) => e.event_name === "AdminSetUserPassword").length;
    const groups = same.filter((e) => e.event_name === "AdminAddUserToGroup").length;
    const highSignal = verified(
      "reach",
      "cognito_admin_created_elevated",
      events.length >= ADMIN_HIGH_USERS || passwords > 0 || OUTSIDE_CLASSES.has(first.src.ip_class),
      { source: "cloudtrail.event", kind: "event", observed_at: first.time, refs: [first.tid] },
    );
    out.push(
      emit(rule, ctx, {
        code: "ADMIN_CREATED",
        account: first.account,
        events: [...events, ...same],
        conditionKeys: ["ADMIN_CREATED", first.account, first.principal.arn_h],
        facts: {
          principal_h: first.principal.arn_h,
          principal_type: first.principal.type,
          users: events.length,
          passwords_set: passwords,
          groups_added: groups,
          ip_class: first.src.ip_class,
        },
        base: "medium",
        escalate: [{ when: highSignal, step: 1 }],
        basis: [ctx.facts.ownership.callerIsDeployer(first)],
      }),
    );
  }
  return out;
}

// The pool walked: ListUsers by one principal past the threshold.
function poolListed(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const listed = ctx.events.filter(
    (e) =>
      e.event_source === COGNITO_SOURCE &&
      e.event_name === "ListUsers" &&
      e.error_code === undefined &&
      e.principal.type !== "Unknown",
  );
  for (const [, events] of groupBy(listed, (e) => `${e.account}|${e.principal.arn_h}`)) {
    if (events.length < LIST_MIN) continue;
    const first = events[0] as EventRecord;
    const highSignal = verified(
      "reach",
      "cognito_pool_listed_elevated",
      events.length >= LIST_HIGH || OUTSIDE_CLASSES.has(first.src.ip_class),
      { source: "cloudtrail.event", kind: "event", observed_at: first.time, refs: [first.tid] },
    );
    out.push(
      emit(rule, ctx, {
        code: "POOL_LISTED",
        account: first.account,
        events,
        conditionKeys: ["POOL_LISTED", first.account, first.principal.arn_h],
        facts: {
          principal_h: first.principal.arn_h,
          principal_type: first.principal.type,
          calls: events.length,
          ip_class: first.src.ip_class,
          by_deployer: events.every((e) => e.principal.is_deployer),
        },
        base: "medium",
        escalate: [{ when: highSignal, step: 1 }],
        basis: [ctx.facts.reach.callerHostileIp(events)],
      }),
    );
  }
  return out;
}

// Sign-ups at volume from one network the estate does not own. Sign-up is unauthenticated, so the caller is the network
// and nothing else; the estate's own egress never forms a group (a NAT is many people).
function signupBursts(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const signups = ctx.events.filter(
    (e) =>
      e.event_source === COGNITO_SOURCE &&
      e.event_name === "SignUp" &&
      e.src.net_h !== undefined &&
      e.src.ip_class !== "org_egress" &&
      e.src.ip_class !== "aws_service",
  );
  for (const [, events] of groupBy(signups, (e) => `${e.account}|${e.src.net_h ?? ""}`)) {
    if (events.length < SIGNUP_MIN) continue;
    const first = events[0] as EventRecord;
    const failed = events.filter((e) => e.error_code !== undefined).length;
    const elevated = verified(
      "use",
      "cognito_signup_burst_elevated",
      events.length >= SIGNUP_MEDIUM || failed >= events.length * SIGNUP_FAILURE_SHARE,
      {
        source: "cloudtrail.event",
        kind: "event",
        observed_at: first.time,
        refs: [first.tid],
      },
    );
    out.push(
      emit(rule, ctx, {
        code: "SIGNUP_BURST",
        account: first.account,
        events,
        conditionKeys: ["SIGNUP_BURST", first.account, first.src.net_h ?? ""],
        facts: {
          net_h: first.src.net_h ?? "",
          ip_class: first.src.ip_class,
          signups: events.length,
          failed,
        },
        base: "low",
        escalate: [{ when: elevated, step: 1 }],
        basis: [ctx.facts.reach.callerHostileIp(events)],
      }),
    );
  }
  return out;
}

// The pool's own configuration changed by hand: a new app client is a new door, a changed pool is a changed lock.
function configChanged(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const changes = ctx.events.filter((e) => byHand(e) && CONFIG_EVENTS.has(e.event_name));
  for (const [, events] of groupBy(changes, (e) => `${e.account}|${e.principal.arn_h}`)) {
    const first = events[0] as EventRecord;
    const names = new Set(events.map((e) => e.event_name));
    const elevated = verified(
      "reach",
      "cognito_config_changed_elevated",
      OUTSIDE_CLASSES.has(first.src.ip_class) || names.has("DeleteUserPool"),
      { source: "cloudtrail.event", kind: "event", observed_at: first.time, refs: [first.tid] },
    );
    out.push(
      emit(rule, ctx, {
        code: "POOL_CONFIG_CHANGED",
        account: first.account,
        events,
        conditionKeys: ["POOL_CONFIG_CHANGED", first.account, first.principal.arn_h],
        facts: {
          principal_h: first.principal.arn_h,
          principal_type: first.principal.type,
          changes: events.length,
          event_names: names.size,
          pool_deleted: names.has("DeleteUserPool"),
          ip_class: first.src.ip_class,
        },
        base: "medium",
        escalate: [{ when: elevated, step: 1 }],
        basis: [ctx.facts.ownership.callerIsDeployer(first)],
      }),
    );
  }
  return out;
}

export const V020A: Rule = {
  thresholds: {
    list_min: LIST_MIN,
    list_high: LIST_HIGH,
    signup_min: SIGNUP_MIN,
    signup_medium: SIGNUP_MEDIUM,
    admin_high_users: ADMIN_HIGH_USERS,
  },
  id: RULE_ID,
  version: VERSION,
  title: cognitoTitles.RULE,
  titles: [...Object.values(TITLES), requestTitles[RULE_ID]],
  pack: "cognito",
  mode: ["log"],
  band: ["low", "high"],
  sources: [...SOURCES],
  needs: ["ev:cognito"],
  eventWatch: [...EVENT_WATCH],
  remediation: "R-20",
  fixtures: {
    positive: [
      "fixtures/rules/V-020a/pos/accounts-minted-by-hand.json",
      "fixtures/rules/V-020a/pos/pool-walked-and-signup-burst.json",
      "fixtures/rules/V-020a/pos/pool-configuration-changed.json",
    ],
    negative: ["fixtures/rules/V-020a/neg/pipeline-and-everyday-traffic.json"],
    empty: ["fixtures/rules/V-020a/empty/events-receipt-failed.json"],
  },
  evaluate(ctx) {
    return [
      ...adminCreated(V020A, ctx),
      ...poolListed(V020A, ctx),
      ...signupBursts(V020A, ctx),
      ...configChanged(V020A, ctx),
    ];
  },
  fingerprint(f) {
    const code = String(f.facts.code);
    const fp = (keys: readonly string[]): Sha256Hex => fingerprintFor(RULE_ID, ruleMajor(VERSION), keys);
    if (code === "SIGNUP_BURST") return fp([code, f.account, String(f.facts.net_h ?? "")]);
    return fp([code, f.account, String(f.facts.principal_h ?? "")]);
  },
};
