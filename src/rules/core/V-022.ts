import { z } from "zod";
import type {
  AccountId,
  AttckId,
  EventName,
  EventRecord,
  EvidenceCitation,
  EvidenceRecord,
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
import { fingerprintFor, KeyedHash as KeyedHashSchema, ruleMajor } from "../../model/index.js";
import { cite, citeEvent, lastCallOf, makeFinding, resourceOf } from "../build.js";
import { gateChecks } from "../checks.js";
import { verified, verifiedValue } from "../facts/index.js";
import {
  REFUSED_SIGN_IN_MANY,
  REFUSED_SIGN_IN_REPEATED,
  requestTitles,
  SIGN_IN_OUTCOME_UNKNOWN,
} from "../shared/request-titles.js";
import type { CheckDecl, Rule, RuleCtx, RuleNeed } from "../types.js";

// V-022 Root & console hygiene, phase-1 slice (aws ID-02/03/06/07/08; CIS 1.3–1.5, 4.2, 4.3).
const RULE_ID = "V-022";
// 1.1: the federation baseline counts only SAML providers some role in the account trusts.
const VERSION = "1.1";
const ROOT_MFA_UNOBSERVED = "Root credential protection unobserved";
const SOURCES: readonly SourceRef[] = [
  "aws ID-02",
  "aws ID-03",
  "aws ID-06",
  "aws ID-07",
  "aws ID-08",
  "CIS 1.3",
  "CIS 1.4",
  "CIS 1.5",
  "CIS 4.2",
  "CIS 4.3",
];

// V-003 owns `CreateUser → CreateLoginProfile` on the same user within 15 min; this rule takes the rest.
export const NEW_USER_CHAIN_MS = 15 * 60 * 1000;
const MAX_CITED_EVENTS = 25;
const USER_RESOURCE_TYPE = "AWS::IAM::User";

export const CODES = [
  "ROOT_ACCESS_KEY",
  "ROOT_MFA_OFF",
  "ROOT_ACTIVITY",
  "CONSOLE_USER_NO_MFA",
  "LOGIN_PROFILE_EXISTING_USER",
  "IAM_USER_CONSOLE_LOGIN",
  "CONSOLE_LOGIN_NO_MFA",
  "MFA_DEVICE_DEACTIVATED",
] as const;
export type Code = (typeof CODES)[number];

export interface CheckSpec {
  // The clause, verbatim.
  clause: string;
  sources: readonly SourceRef[];
  title: string;
  floor: Sev;
  ceiling: Sev;
  attck: readonly AttckId[];
  mode: "state" | "log";
}

// One named check.4 clause.
export const CHECKS: Readonly<Record<Code, CheckSpec>> = {
  ROOT_ACCESS_KEY: {
    clause: "root keys exist",
    sources: ["aws ID-02", "CIS 1.4"],
    title: "Root account holds an access key",
    floor: "critical",
    ceiling: "critical",
    attck: ["T1078.004"],
    mode: "state",
  },
  ROOT_MFA_OFF: {
    clause: "root MFA off",
    sources: ["aws ID-02", "CIS 1.5"],
    title: "Root account has no MFA",
    // The root user can do anything in the account and cannot be limited by any policy in it: a password alone
    // standing in front of it is the account's widest takeover path, critical as AWS's own baseline rates it.
    floor: "critical",
    ceiling: "critical",
    attck: ["T1078.004"],
    mode: "state",
  },
  ROOT_ACTIVITY: {
    clause: "root activity (non-service) in 24 h",
    sources: ["aws ID-03", "CIS 4.3"],
    title: "Root credentials used in the last 24 h",
    floor: "critical",
    ceiling: "critical",
    attck: ["T1078.004"],
    mode: "log",
  },
  CONSOLE_USER_NO_MFA: {
    clause: "console users password_enabled and not mfa_active",
    sources: ["aws ID-07", "CIS 1.3"],
    title: "Console user with a password and no MFA",
    floor: "medium",
    ceiling: "high",
    attck: ["T1078.004"],
    mode: "state",
  },
  LOGIN_PROFILE_EXISTING_USER: {
    clause: "CreateLoginProfile/UpdateLoginProfile on existing users",
    sources: ["aws ID-06"],
    title: "Login profile created or changed on an existing user",
    floor: "high",
    ceiling: "critical",
    attck: ["T1098", "T1078.004"],
    mode: "log",
  },
  IAM_USER_CONSOLE_LOGIN: {
    clause: "IAM-user ConsoleLogin where federation is baseline",
    sources: ["aws ID-07"],
    title: "IAM-user console login where federation is the baseline",
    floor: "high",
    ceiling: "critical",
    attck: ["T1078.004"],
    mode: "log",
  },
  CONSOLE_LOGIN_NO_MFA: {
    clause: "MFAUsed=No",
    sources: ["aws ID-07", "CIS 4.2"],
    title: "Console login without MFA",
    floor: "high",
    ceiling: "critical",
    attck: ["T1078.004"],
    mode: "log",
  },
  MFA_DEVICE_DEACTIVATED: {
    clause: "MFA device deactivation",
    sources: ["aws ID-08"],
    title: "MFA device deactivated or deleted",
    floor: "high",
    ceiling: "critical",
    attck: ["T1556.006"],
    mode: "log",
  },
};

export const TITLES: Readonly<Record<Code, string>> = Object.fromEntries(
  CODES.map((c) => [c, CHECKS[c].title]),
) as Record<Code, string>;

export const EVENT_WATCH: readonly EventName[] = [
  "CreateUser",
  "CreateLoginProfile",
  "UpdateLoginProfile",
  "ConsoleLogin",
  "DeactivateMFADevice",
  "DeleteVirtualMFADevice",
];

const LOGIN_PROFILE_EVENTS: ReadonlySet<string> = new Set(["CreateLoginProfile", "UpdateLoginProfile"]);
const MFA_DEVICE_EVENTS: ReadonlySet<string> = new Set(["DeactivateMFADevice", "DeleteVirtualMFADevice"]);

// normalise/kinds.ts: `arn` → `arn_h`; the CSV booleans coerce; `is_root` comes from the run/pages join.
const ReportRow = z.looseObject({
  arn_h: KeyedHashSchema.optional(),
  is_root: z.boolean().default(false),
  password_enabled: z.boolean().optional(),
  mfa_active: z.boolean().optional(),
  access_key_1_active: z.boolean().optional(),
  access_key_2_active: z.boolean().optional(),
  root_access_keys_present: z.boolean().optional(),
});
type ReportRow = z.infer<typeof ReportRow>;
const UserMaterial = z.looseObject({ Arn_h: KeyedHashSchema.optional() });
// normalisePolicyDocument: a SAML trust principal is {h: keyed(provider ARN), kind: "saml"}. Statements parse one by
// one, so a statement the schema refuses costs only itself.
const TrustStatement = z.looseObject({
  Effect: z.enum(["Allow", "Deny"]).optional(),
  Principal: z
    .looseObject({
      Federated: z.array(z.looseObject({ h: KeyedHashSchema, kind: z.string().optional() })).default([]),
    })
    .optional(),
});
const RoleMaterial = z.looseObject({
  AssumeRolePolicyDocument: z.looseObject({ Statement: z.array(z.unknown()).default([]) }).optional(),
});

const ROW_FIELDS: Readonly<Record<"ROOT_ACCESS_KEY" | "ROOT_MFA_OFF" | "CONSOLE_USER_NO_MFA", FieldPath[]>> = {
  ROOT_ACCESS_KEY: ["material.is_root", "material.access_key_1_active", "material.access_key_2_active"],
  ROOT_MFA_OFF: [
    "material.is_root",
    "material.mfa_active",
    "material.password_enabled",
    "material.access_key_1_active",
    "material.access_key_2_active",
  ],
  CONSOLE_USER_NO_MFA: ["material.is_root", "material.password_enabled", "material.mfa_active"],
};

const EVENT_FIELDS: Readonly<Record<Exclude<Code, keyof typeof ROW_FIELDS>, FieldPath[]>> = {
  ROOT_ACTIVITY: [
    "event_name",
    "principal.type",
    "invoked_by",
    "read_only",
    "request.ConsoleLogin",
    "request.LoginFailure",
    "request.MFAUsed",
    "error_code",
  ],
  IAM_USER_CONSOLE_LOGIN: [
    "event_name",
    "principal.type",
    "request.ConsoleLogin",
    "request.LoginFailure",
    "principal.mfa",
    "error_code",
  ],
  CONSOLE_LOGIN_NO_MFA: [
    "event_name",
    "principal.type",
    "request.ConsoleLogin",
    "request.LoginFailure",
    "request.MFAUsed",
    "principal.mfa",
    "error_code",
  ],
  LOGIN_PROFILE_EXISTING_USER: ["event_name", "principal.arn_h", "resources", "error_code"],
  MFA_DEVICE_DEACTIVATED: ["event_name", "principal.arn_h", "resources", "error_code"],
};

const ROOT_ACTIVITY_NOTE = "read-only root calls outside the named event families are not read (lookup source)";

function activeKeys(row: ReportRow): number {
  return Number(row.access_key_1_active === true) + Number(row.access_key_2_active === true);
}

function byTid(a: EventRecord, b: EventRecord): number {
  return a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0;
}

// The one region the cited events share, else none: IAM events land in the global region, console sign-ins and root API
// calls wherever the caller went.
function regionOf(events: readonly EventRecord[]): Region | undefined {
  const regions = new Set(events.map((e) => e.region));
  return regions.size === 1 ? events[0]?.region : undefined;
}

function targetOf(e: EventRecord): KeyedHash | undefined {
  return (e.resources.find((r) => r.type === USER_RESOURCE_TYPE) ?? e.resources[0])?.arn_h;
}

// The actor, then every resource the records name; identity is the keyed hash, never the display handle.
function resourcesOf(events: readonly EventRecord[]): FindingResource[] {
  const out = new Map<KeyedHash, FindingResource>();
  for (const e of events) {
    if (!out.has(e.principal.arn_h)) {
      out.set(e.principal.arn_h, { handle: e.principal.handle, type: e.principal.type, asset_class: "identity" });
    }
    for (const r of e.resources) {
      if (out.has(r.arn_h)) continue;
      out.set(r.arn_h, {
        handle: r.handle,
        type: r.type,
        asset_class: r.type.startsWith("AWS::IAM::") ? "identity" : "none",
      });
    }
  }
  return [...out.values()];
}

interface AccountPosture {
  saml_providers: number;
  // Of those, the ones some role in the account names in an Allow statement. null: the account's iam receipt is not OK,
  // so its role list may be short and a trusted provider cannot be told from a leftover.
  saml_providers_trusted: number | null;
  // null: no credential-report row for the account this run (report timed out; the iam receipt says PARTIAL).
  console_users: number | null;
}

// "Federation is baseline": the account signs its console in through a SAML provider some role trusts (Identity Center
// leaves one per member account, trusted by its AWSReservedSSO roles), or its credential report carries no console
// password at all.
function federationBaseline(p: AccountPosture): boolean {
  return (p.saml_providers_trusted ?? p.saml_providers) > 0 || p.console_users === 0;
}

// `<account>|<keyed provider ARN>` for every SAML principal a role's Allow statement names.
function samlTrusts(ctx: RuleCtx): Set<string> {
  const out = new Set<string>();
  for (const record of ctx.snapshot.byKind("iam.role")) {
    const m = RoleMaterial.safeParse(record.material);
    if (!m.success) continue;
    for (const raw of m.data.AssumeRolePolicyDocument?.Statement ?? []) {
      const st = TrustStatement.safeParse(raw);
      if (!st.success || st.data.Effect !== "Allow") continue;
      for (const f of st.data.Principal?.Federated ?? []) {
        if (f.kind === "saml") out.add(`${record.source.account}|${f.h}`);
      }
    }
  }
  return out;
}

function postureByAccount(ctx: RuleCtx): (account: AccountId) => AccountPosture {
  const out = new Map<AccountId, AccountPosture>();
  const at = (account: AccountId): AccountPosture => {
    let p = out.get(account);
    if (p === undefined) {
      const rolesRead =
        verifiedValue(ctx.facts.environment.scopeNeedStatus("iam.role", { account, region: "global" }), "FAILED") ===
        "OK";
      p = { saml_providers: 0, saml_providers_trusted: rolesRead ? 0 : null, console_users: null };
      out.set(account, p);
    }
    return p;
  };
  const trusts = samlTrusts(ctx);
  for (const record of ctx.snapshot.byKind("iam.saml_provider")) {
    const p = at(record.source.account);
    p.saml_providers += 1;
    // The trust's `h` and the provider's stable id are the same keyed ARN (normalise/evidence.ts, kinds.ts).
    const key = `${record.source.account}|${record.resource.stable_id_h}`;
    if (p.saml_providers_trusted !== null && trusts.has(key)) p.saml_providers_trusted += 1;
  }
  for (const record of ctx.snapshot.byKind("iam.credential_report")) {
    const row = ReportRow.safeParse(record.material);
    if (!row.success) continue;
    const p = at(record.source.account);
    p.console_users = (p.console_users ?? 0) + Number(!row.data.is_root && row.data.password_enabled === true);
  }
  return at;
}

function usersInSnapshot(ctx: RuleCtx): Set<KeyedHash> {
  const out = new Set<KeyedHash>();
  for (const record of ctx.snapshot.byKind("iam.user")) {
    const m = UserMaterial.safeParse(record.material);
    if (m.success && m.data.Arn_h !== undefined) out.add(m.data.Arn_h);
  }
  return out;
}

function rowFinding(
  rule: Rule,
  ctx: RuleCtx,
  code: keyof typeof ROW_FIELDS,
  record: EvidenceRecord,
  facts: Facts,
): Finding {
  const spec = CHECKS[code];
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: spec.floor,
    ceiling: spec.ceiling,
    band: rule.band,
    basis: [
      verified("ownership", `credential_${code.toLowerCase()}`, true, {
        source: record.kind,
        kind: "evidence",
        observed_at: record.observed_at,
        refs: [record.eid],
      }),
    ],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [code, record.eid],
    mode: "state",
    title: spec.title,
    account: record.source.account,
    region: record.source.region,
    resources: [resourceOf(record)],
    evidence: [
      cite(
        record,
        code !== "CONSOLE_USER_NO_MFA" && record.material.root_access_keys_present !== undefined
          ? [...ROW_FIELDS[code], "material.root_access_keys_present"]
          : ROW_FIELDS[code],
      ),
    ],
    facts: { ...facts, code },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: [...spec.attck], sources: [...spec.sources] },
    exposure: graded.exposure,
  });
}

// aws ID-02, ID-07; CIS 1.3–1.5: the credential report rows.
function postureFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const records = [...ctx.snapshot.byKind("iam.credential_report")].sort((a, b) => (a.eid < b.eid ? -1 : 1));
  for (const record of records) {
    const parsed = ReportRow.safeParse(record.material);
    if (!parsed.success) continue;
    const row = parsed.data;
    const keys = activeKeys(row);
    if (row.is_root) {
      const keyPresent = row.root_access_keys_present ?? keys > 0;
      if (keyPresent) {
        const facts: Facts =
          row.root_access_keys_present === true
            ? { root_access_keys_present: true }
            : {
                keys_active: keys,
                key_1_active: row.access_key_1_active === true,
                key_2_active: row.access_key_2_active === true,
              };
        if (row.mfa_active !== undefined) facts.mfa_active = row.mfa_active;
        out.push(rowFinding(rule, ctx, "ROOT_ACCESS_KEY", record, facts));
      }
      const hasCredentials = keyPresent || row.password_enabled === true;
      const noCredentials = row.password_enabled === false && row.root_access_keys_present === false;
      if (noCredentials || row.mfa_active === true) continue;
      const mfa = rowFinding(rule, ctx, "ROOT_MFA_OFF", record, {
        ...(row.root_access_keys_present === undefined
          ? { keys_active: keys }
          : { root_access_keys_present: row.root_access_keys_present }),
        ...(row.mfa_active === undefined ? {} : { mfa_active: row.mfa_active }),
        ...(row.password_enabled === undefined ? {} : { password_enabled: row.password_enabled }),
      });
      if (hasCredentials && row.mfa_active === false) out.push(mfa);
      else {
        out.push({
          ...mfa,
          title: ROOT_MFA_UNOBSERVED,
          state: "UNOBSERVED",
          severity: { floor: "info", ceiling: "info", assigned: "info", reasons: [] },
          coverage_note: "Warden could not check whether root credentials are protected by MFA.",
        });
      }
      continue;
    }
    if (row.password_enabled === true && row.mfa_active === false) {
      out.push(
        rowFinding(rule, ctx, "CONSOLE_USER_NO_MFA", record, {
          password_enabled: true,
          mfa_active: false,
          keys_active: keys,
        }),
      );
    }
  }
  return out;
}

interface LogSpec {
  code: Exclude<Code, keyof typeof ROW_FIELDS>;
  account: AccountId;
  events: EventRecord[];
  conditionKeys: readonly string[];
  facts: Facts;
  // The grade before any raise; the check's floor unless given.
  base?: Sev;
  coverage_note?: string;
}

function signInRefused(e: EventRecord): boolean {
  return e.error_code !== undefined || e.request.ConsoleLogin === "Failure" || e.request.LoginFailure !== undefined;
}

function signInTitle(events: EventRecord[], successTitle: string): string {
  if (events.every(signInRefused)) return requestTitles[RULE_ID];
  if (events.some((e) => !signInRefused(e) && e.request.ConsoleLogin === "Success")) return successTitle;
  return SIGN_IN_OUTCOME_UNKNOWN;
}

// A refused-only sign-in group is graded by how many refusals it holds; any other group keeps the check's floor.
function signInBase(events: EventRecord[], floor: Sev): Sev {
  if (!events.every(signInRefused) || events.length >= REFUSED_SIGN_IN_MANY) return floor;
  return events.length >= REFUSED_SIGN_IN_REPEATED ? "medium" : "low";
}

function logFinding(rule: Rule, ctx: RuleCtx, spec: LogSpec): Finding {
  const check = CHECKS[spec.code];
  const events = [...spec.events].sort(byTid);
  const signIn = ["IAM_USER_CONSOLE_LOGIN", "CONSOLE_LOGIN_NO_MFA"].includes(spec.code);
  const cited = events.slice(0, MAX_CITED_EVENTS);
  const evidence: EvidenceCitation[] = cited.map((e) => citeEvent(e, EVENT_FIELDS[spec.code]));
  const region = regionOf(events);
  const resources = resourcesOf(events);
  const outsideFact = ctx.facts.reach.callerOutsideOrgAny(events);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: spec.base ?? (signIn ? signInBase(events, check.floor) : check.floor),
    ceiling: check.ceiling,
    band: rule.band,
    externalPrincipal: outsideFact,
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: spec.conditionKeys,
    mode: "log",
    title: signIn ? signInTitle(events, check.title) : check.title,
    account: spec.account,
    ...(region !== undefined ? { region } : {}),
    resources,
    evidence,
    facts: {
      ...spec.facts,
      code: spec.code,
      events: events.length,
      events_cited: cited.length,
      ...lastCallOf(events),
    },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: [...check.attck], sources: [...check.sources] },
    exposure: graded.exposure,
    ...(spec.coverage_note !== undefined ? { coverage_note: spec.coverage_note } : {}),
  });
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

const byPrincipal = (e: EventRecord): string => `${e.account}|${e.principal.arn_h}`;

// aws ID-03; CIS 4.3: `userIdentity.type = Root` without `invokedBy` — a service acting for root is not root.
function rootActivity(rule: Rule, ctx: RuleCtx): Finding[] {
  const roots = ctx.events.filter((e) => e.principal.type === "Root" && e.invoked_by === undefined);
  return groupBy(roots, byPrincipal).map(([, events]) => {
    const first = events[0] as EventRecord;
    const logins = events.filter(
      (e) => e.event_name === "ConsoleLogin" && e.request.ConsoleLogin === "Success" && !signInRefused(e),
    );
    return logFinding(rule, ctx, {
      code: "ROOT_ACTIVITY",
      account: first.account,
      events,
      conditionKeys: ["ROOT_ACTIVITY", first.account, first.principal.arn_h],
      facts: {
        principal_h: first.principal.arn_h,
        writes: events.filter((e) => !e.read_only).length,
        console_logins: logins.length,
        logins_without_mfa: logins.filter((e) => e.request.MFAUsed === "No").length,
        denied: events.filter((e) => (e.event_name === "ConsoleLogin" ? signInRefused(e) : e.error_code !== undefined))
          .length,
        regions: new Set(events.map((e) => e.region)).size,
      },
      coverage_note: ROOT_ACTIVITY_NOTE,
    });
  });
}

// Federated sign-ins can carry MFAUsed=No because the IdP did the MFA.
function consoleLogins(rule: Rule, ctx: RuleCtx): Finding[] {
  const posture = postureByAccount(ctx);
  const logins = ctx.events.filter((e) => e.event_name === "ConsoleLogin" && e.principal.type === "IAMUser");
  const out: Finding[] = [];
  for (const [, events] of groupBy(logins, byPrincipal)) {
    const first = events[0] as EventRecord;
    const p = posture(first.account);
    const baseline = federationBaseline(p);
    // The session flag cannot establish whether the console challenge happened.
    const withoutMfa = events.filter((e) => e.request.MFAUsed === "No");
    const shared: Facts = {
      principal_h: first.principal.arn_h,
      federation_baseline: baseline,
      saml_providers: p.saml_providers,
      ...(p.saml_providers_trusted !== null ? { saml_providers_trusted: p.saml_providers_trusted } : {}),
      ...(p.console_users !== null ? { console_users: p.console_users } : {}),
    };
    if (baseline) {
      out.push(
        logFinding(rule, ctx, {
          code: "IAM_USER_CONSOLE_LOGIN",
          account: first.account,
          events,
          conditionKeys: ["IAM_USER_CONSOLE_LOGIN", first.account, first.principal.arn_h],
          facts: { ...shared, logins: events.length, logins_without_mfa: withoutMfa.length },
        }),
      );
    }
    if (withoutMfa.length > 0) {
      out.push(
        logFinding(rule, ctx, {
          code: "CONSOLE_LOGIN_NO_MFA",
          account: first.account,
          events: withoutMfa,
          conditionKeys: ["CONSOLE_LOGIN_NO_MFA", first.account, first.principal.arn_h],
          facts: { ...shared, logins: withoutMfa.length },
        }),
      );
    }
  }
  return out;
}

// V-003's chain: the same user created in the window. An event that names no target still carries the user name as a
// handle, and handles from one run and one account are equal only for the same name; they never enter a fingerprint.
// With neither, a first password follows a CreateUser by the same actor in the 15 min before. A password reset never
// does: the user it names existed already.
function newUserChain(e: EventRecord, target: KeyedHash | undefined, createUsers: readonly EventRecord[]): boolean {
  const t = Date.parse(e.time);
  return createUsers.some((c) => {
    if (c.account !== e.account) return false;
    const created = targetOf(c);
    if (target !== undefined && created !== undefined) return created === target;
    const name = e.request.userName;
    const createdName = c.request.userName;
    if (name !== undefined && createdName !== undefined) return name === createdName;
    if (e.event_name === "UpdateLoginProfile") return false;
    const dt = t - Date.parse(c.time);
    return c.principal.arn_h === e.principal.arn_h && dt >= 0 && dt <= NEW_USER_CHAIN_MS;
  });
}

interface TargetGroup {
  target: KeyedHash | undefined;
  events: EventRecord[];
}

// (actor, target) when the event names its user; one finding per event when it does not.
function groupByTarget(events: readonly EventRecord[]): TargetGroup[] {
  const groups = new Map<string, TargetGroup>();
  for (const e of [...events].sort(byTid)) {
    const target = targetOf(e);
    const key = `${e.account}|${e.principal.arn_h}|${target ?? `tid:${e.tid}`}`;
    const g = groups.get(key);
    if (g === undefined) groups.set(key, { target, events: [e] });
    else g.events.push(e);
  }
  return [...groups.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([, g]) => g);
}

function targetKeys(code: Code, g: TargetGroup): string[] {
  const first = g.events[0] as EventRecord;
  return [code, first.account, first.principal.arn_h, g.target ?? `tid:${first.tid}`];
}

function targetFacts(g: TargetGroup, users: ReadonlySet<KeyedHash>): Facts {
  const first = g.events[0] as EventRecord;
  const facts: Facts = {
    principal_h: first.principal.arn_h,
    target_known: g.target !== undefined,
    self: g.target !== undefined && g.target === first.principal.arn_h,
  };
  if (g.target !== undefined) {
    facts.target_h = g.target;
    facts.in_snapshot = users.has(g.target);
  }
  return facts;
}

// aws ID-06: a console password added to, or reset on, a user that was not just created.
function loginProfiles(rule: Rule, ctx: RuleCtx): Finding[] {
  const createUsers = ctx.events.filter((e) => e.event_name === "CreateUser" && e.error_code === undefined);
  const users = usersInSnapshot(ctx);
  const events = ctx.events.filter(
    (e) =>
      LOGIN_PROFILE_EVENTS.has(e.event_name) &&
      e.error_code === undefined &&
      !newUserChain(e, targetOf(e), createUsers),
  );
  return groupByTarget(events).map((g) =>
    logFinding(rule, ctx, {
      code: "LOGIN_PROFILE_EXISTING_USER",
      account: (g.events[0] as EventRecord).account,
      events: g.events,
      conditionKeys: targetKeys("LOGIN_PROFILE_EXISTING_USER", g),
      facts: {
        ...targetFacts(g, users),
        created: g.events.filter((e) => e.event_name === "CreateLoginProfile").length,
        updated: g.events.filter((e) => e.event_name === "UpdateLoginProfile").length,
      },
    }),
  );
}

const same = (a: unknown, b: unknown): boolean => a !== undefined && a === b;

// A device must be deactivated before it can be deleted: the delete is the second half of one change when the same
// actor names the same user or the same device.
function finishes(deleted: EventRecord, deactivated: EventRecord): boolean {
  return (
    deleted.account === deactivated.account &&
    deleted.principal.arn_h === deactivated.principal.arn_h &&
    deactivated.time <= deleted.time &&
    (same(targetOf(deleted), targetOf(deactivated)) ||
      same(deleted.request.serialNumber, deactivated.request.serialNumber))
  );
}

// An MFA device taken off a user. A delete on its own removed a device that protected nobody. A new device
// enrolled afterwards lowers nothing: somebody taking the account over enrols their own.
function mfaDeactivations(rule: Rule, ctx: RuleCtx): Finding[] {
  const users = usersInSnapshot(ctx);
  const events = ctx.events.filter((e) => MFA_DEVICE_EVENTS.has(e.event_name) && e.error_code === undefined);
  const groups = groupByTarget(events.filter((e) => e.event_name === "DeactivateMFADevice"));
  const alone: EventRecord[] = [];
  for (const e of events.filter((x) => x.event_name === "DeleteVirtualMFADevice")) {
    const change = groups.find((g) => g.events.some((d) => d.event_name !== e.event_name && finishes(e, d)));
    if (change === undefined) alone.push(e);
    else change.events = [...change.events, e].sort(byTid);
  }
  return [...groups, ...groupByTarget(alone)].map((g) =>
    logFinding(rule, ctx, {
      code: "MFA_DEVICE_DEACTIVATED",
      account: (g.events[0] as EventRecord).account,
      events: g.events,
      conditionKeys: targetKeys("MFA_DEVICE_DEACTIVATED", g),
      ...(g.events.some((e) => e.event_name === "DeactivateMFADevice") ? {} : { base: "info" }),
      facts: {
        ...targetFacts(g, users),
        deactivated: g.events.filter((e) => e.event_name === "DeactivateMFADevice").length,
        deleted: g.events.filter((e) => e.event_name === "DeleteVirtualMFADevice").length,
        by_root: g.events.some((e) => e.principal.type === "Root"),
      },
    }),
  );
}

// Per-check needs: each names the kinds it reads, so a kind unread in one account holds only the checks that read it
// there (I11).
const NEEDS_BY_CODE: Readonly<Record<Code, RuleNeed[]>> = {
  ROOT_ACCESS_KEY: ["iam.credential_report"],
  ROOT_MFA_OFF: ["iam.credential_report"],
  CONSOLE_USER_NO_MFA: ["iam.credential_report"],
  ROOT_ACTIVITY: ["ev:identity"],
  IAM_USER_CONSOLE_LOGIN: ["ev:identity", "iam.credential_report", "iam.role", "iam.saml_provider"],
  CONSOLE_LOGIN_NO_MFA: ["ev:identity", "iam.credential_report", "iam.role", "iam.saml_provider"],
  LOGIN_PROFILE_EXISTING_USER: ["ev:identity", "iam.user"],
  MFA_DEVICE_DEACTIVATED: ["ev:identity", "iam.user"],
};
export const CHECK_DECLS: readonly CheckDecl[] = CODES.map(
  (id): CheckDecl => ({ id, mode: CHECKS[id].mode, needs: NEEDS_BY_CODE[id] }),
);

export const V022: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Root and console hygiene",
  titles: [...Object.values(TITLES), ROOT_MFA_UNOBSERVED, requestTitles[RULE_ID], SIGN_IN_OUTCOME_UNKNOWN],
  pack: "core",
  mode: ["state", "log"],
  band: ["info", "critical"],
  sources: [...SOURCES],
  // iam.role: the trusts that make a SAML provider the federation baseline, off the same iam receipt.
  needs: ["iam.credential_report", "iam.user", "iam.role", "iam.saml_provider", "ev:identity"],
  checkFact: "code",
  checks: CHECK_DECLS,
  eventWatch: [...EVENT_WATCH],
  controls: ["C2", "C3"],
  remediation: "R-10",
  fixtures: {
    positive: [
      "fixtures/rules/V-022/pos/root-keys-mfa-off-console-user.json",
      "fixtures/rules/V-022/pos/root-activity-and-console-events.json",
      "fixtures/rules/V-022/pos/trusted-saml-provider-login.json",
    ],
    negative: [
      "fixtures/rules/V-022/neg/federated-estate-quiet.json",
      "fixtures/rules/V-022/neg/untrusted-saml-provider-login.json",
    ],
    empty: [
      "fixtures/rules/V-022/empty/iam-receipt-failed.json",
      "fixtures/rules/V-022/empty/events-receipt-failed.json",
    ],
  },
  evaluate(ctx) {
    return gateChecks(V022, ctx, [
      ...postureFindings(V022, ctx),
      ...rootActivity(V022, ctx),
      ...consoleLogins(V022, ctx),
      ...loginProfiles(V022, ctx),
      ...mfaDeactivations(V022, ctx),
    ]);
  },
  fingerprint(f) {
    const code = String(f.facts.code);
    const ref = f.evidence[0]?.ref ?? "";
    const principal = String(f.facts.principal_h ?? "");
    const fp = (keys: readonly string[]): Sha256Hex => fingerprintFor(RULE_ID, ruleMajor(VERSION), keys);
    switch (code) {
      case "ROOT_ACCESS_KEY":
      case "ROOT_MFA_OFF":
      case "CONSOLE_USER_NO_MFA":
        return fp([code, ref]);
      case "ROOT_ACTIVITY":
      case "IAM_USER_CONSOLE_LOGIN":
      case "CONSOLE_LOGIN_NO_MFA":
        return fp([code, f.account, principal]);
      default: {
        const target = typeof f.facts.target_h === "string" ? f.facts.target_h : `tid:${ref}`;
        return fp([code, f.account, principal, target]);
      }
    }
  },
};
